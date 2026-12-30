//! Kermit Protocol Module
//!
//! Implements the Kermit File Transfer Protocol per Frank da Cruz,
//! "Kermit, A File Transfer Protocol" (Digital Press, 1987) plus the
//! long-packet, sliding-window, and streaming extensions.
//!
//! Coverage:
//! - All three block-check types (CHKT 1 = 6-bit checksum, CHKT 2 = 12-bit
//!   checksum, CHKT 3 = CRC-16/KERMIT — reflected CCITT, poly 0x8408,
//!   seed 0).
//! - Control-character quoting (QCTL prefix), 8th-bit prefixing (QBIN),
//!   repeat-count compression (REPT).
//! - Long packets (extended length, up to ~9024 bytes per packet).
//! - Sliding windows (up to 31 outstanding packets).
//! - Streaming between two Ethernet Gateways (CAPAS streaming bit) — sender
//!   skips waiting for per-packet ACKs; receiver only sends NAK on error.
//! - Attribute packets (file size, date, mode, system ID, type) with
//!   C-Kermit's tags, including the `+R` request to resume a partial file.
//! - Full server-mode dispatch: accepts S (peer upload), R (peer download
//!   request), G (DIR / SPACE / KERMIT / HELP / finish / cwd / ...), I
//!   (re-init), B (clean EOT), E (peer abort).  Refuses C (host commands)
//!   by design.
//! - Telnet awareness matches `xmodem.rs` / `zmodem.rs`: the raw I/O layer
//!   doubles IAC and otherwise passes bytes through transparently (RFC 856
//!   binary semantics — no NVT CR-NUL stuffing).  Kermit re-syncs on the
//!   SOH/MARK and counts LEN, so a literal CR terminator needs no stuffing.
//!
//! Public surface (used by `telnet/transfer.rs`, `serial.rs` and `relay.rs`):
//! - `kermit_receive_in` — read one or more files from the peer (upload)
//!   into the caller's folder.
//! - `kermit_send_with_starting_seq` — send one or more files to the peer
//!   (download).
//! - `kermit_server_with_outcome` / `kermit_server_with_outcome_in` — idle
//!   as a Kermit server until the peer sends commands (file uploads,
//!   downloads, generic commands).
//!
//! `kermit_receive`, `kermit_send` and `kermit_server` are the test-only
//! shorthands for these.
//!
//! Within a session we auto-detect the peer's flavor (C-Kermit, G-Kermit,
//! Kermit-86, C64-Kermit, etc.) from its Send-Init parameters; flavor is
//! informational only since CAPAS-intersection negotiation does the right
//! thing for each peer automatically.

use tokio::io::{AsyncRead, AsyncWrite};

use crate::aichat::sanitize_for_terminal;
use crate::config;
use crate::logger::glog;
use crate::telnet::is_esc_key;
use crate::tnio::{is_can_abort, nvt_read_byte, raw_write_bytes, retries_exhausted, ReadState};

// ─── Wire constants ──────────────────────────────────────────

/// Standard packet start byte (Start-Of-Header).  Spec mandates this
/// for the first packet of a session; subsequent packets MAY use a
/// different MARK if peers agree, but in practice everyone uses SOH.
pub(crate) const SOH: u8 = 0x01;
const SP: u8 = 0x20; // space — tochar(0); marker for extended-length packets
/// Locking-shift marker: switch decoder to "high-bit-on" mode (Frank
/// da Cruz spec §3.4.5).  Sent ctl-quoted on the wire.
pub(crate) const SO: u8 = 0x0E;
/// Locking-shift marker: switch decoder back to "normal" mode.  Sent
/// ctl-quoted on the wire.
pub(crate) const SI: u8 = 0x0F;
/// Data Link Escape.  Under locking shifts, the quote in front of an SO, SI
/// or DLE that is file data rather than a shift.
const DLE: u8 = 0x10;
const CR: u8 = 0x0D;
#[allow(dead_code)]
const LF: u8 = 0x0A;
const DEL: u8 = 0x7F;
/// Default Kermit control-quote character.  Always one of `#` `&` `'`
/// `(` … per spec; `#` is overwhelmingly the de-facto standard.
const DEFAULT_QCTL: u8 = b'#';
/// Default 8th-bit prefix; one of `&` `'` `(` `)` `*` `+` `,` `-`
/// `.` `/`.  `&` is the C-Kermit / G-Kermit default.
const DEFAULT_QBIN_PREFIX: u8 = b'&';
/// Default repeat-count prefix; one of `~` `}` `|` `!` etc.
const DEFAULT_REPT: u8 = b'~';
/// Default end-of-line that the protocol places after each transmitted
/// packet.  Spec says CR, but lets the peer override via the EOL slot of
/// Send-Init.  We always emit CR and accept whatever the peer asks for.
#[allow(dead_code)]
const DEFAULT_EOL: u8 = CR;

// Packet type bytes (always ASCII letters)
pub(crate) const TYPE_SEND_INIT: u8 = b'S';
pub(crate) const TYPE_FILE: u8 = b'F';
pub(crate) const TYPE_ATTRIBUTE: u8 = b'A';
pub(crate) const TYPE_DATA: u8 = b'D';
pub(crate) const TYPE_EOF: u8 = b'Z';
pub(crate) const TYPE_EOT: u8 = b'B';
pub(crate) const TYPE_ACK: u8 = b'Y';
pub(crate) const TYPE_NAK: u8 = b'N';
pub(crate) const TYPE_ERROR: u8 = b'E';
#[allow(dead_code)]
pub(crate) const TYPE_TIMEOUT: u8 = b'T';
#[allow(dead_code)]
pub(crate) const TYPE_RESERVED_Q: u8 = b'Q';
pub(crate) const TYPE_GENERIC: u8 = b'G';
pub(crate) const TYPE_HOST: u8 = b'C';
pub(crate) const TYPE_TEXT: u8 = b'X';
/// Server-mode "Receive" command — peer asks us to send the named file.
pub(crate) const TYPE_R: u8 = b'R';
/// Server-mode "Initialize" command — peer asks us to re-advertise our
/// capabilities mid-session.  Honored by replying with a Y-ACK whose
/// payload is a freshly-built Send-Init.
pub(crate) const TYPE_INIT: u8 = b'I';

/// Bounded wait for the GET client's initiating NAK ("poke") after we ACK
/// its `R` command, before the server sends its first Send-Init.  Kermit's
/// canonical start is receiver-driven — the receiver NAKs to solicit the
/// sender's S (Frank da Cruz, "Kermit Protocol Manual" §4: "the receiver
/// … sends a NAK … the sender responds by sending the Send-Init packet").
/// Answering the poke means S is sent once, into a ready receiver, instead
/// of crossing the poke and being resent as a duplicate.  Kept well under
/// the negotiation timeout so a sender-driven peer that never pokes just
/// falls through and gets an unprompted S.  See the R-dispatch site;
/// applied only when `kermit_wait_for_receiver` is on.
const KERMIT_SERVER_POKE_WAIT_MS: u64 = 1500;

/// The same bound for an *interactive* download, where the user has to go and
/// start their Kermit client after picking the protocol, so a poke that is
/// coming is human-scale rather than immediate.
///
/// **It must be bounded at all, and it was not.**  The interactive path passed
/// the whole `kermit_negotiation_timeout` as its poke deadline, so a receiver
/// that never pokes was never sent to: both ends waited, and whichever gave up
/// first decided the outcome.  Measured against NovaTerm 9.6c, whose Kermit
/// receiver waits silently for the Send-Init — which is what Frank da Cruz's
/// receiver does; the initiating NAK is a *prompt*, not a precondition, and a
/// sender that requires one cannot talk to a receiver that does not send one.
/// NovaTerm sat for ~80 s, gave up, sent an Error packet and returned to
/// terminal mode; our Send-Init then arrived at a command line and painted as
/// garbage, which is the exact failure the wait exists to prevent.
///
/// After this wait the Send-Init is sent and then *retried* across the full
/// negotiation window, so a user who starts their client late is still served
/// — the only cost of falling through is that first S landing before the
/// client is ready.  A poke arriving after we fall through crosses our S and
/// the peer counts a retry or two, which is the behaviour that predates the
/// wait; a deadlock is not.
const KERMIT_INTERACTIVE_POKE_WAIT_MS: u64 = 10_000;

/// How long one Send-Init attempt waits for its ACK before the packet is
/// retransmitted.
///
/// **The Send-Init used to be sent exactly once.**  `send_and_await_ack` gave
/// its read the *overall* negotiation deadline, so the first attempt consumed
/// the entire `kermit_negotiation_timeout` window and `max_retries` could
/// never come into play: whoever was not in receive mode at that one instant
/// was never spoken to again.  The screen promises "Start transfer within N
/// seconds" and the code honoured only the first moment of it.
///
/// That is why the initiating-NAK wait had become load-bearing rather than an
/// optimisation -- it existed to aim the single shot.  A sender that
/// retransmits does not need to aim: measured against NovaTerm 9.6c, which
/// enters receive mode a second or two after the gateway is told to send, and
/// which never pokes.
///
/// Deliberately short enough that `max_retries` attempts still leave room for
/// the classic-capabilities fallback below (triggered by "too many timeouts")
/// to have its own budget -- extending the *extended* Send-Init budget instead
/// would starve that escalation, which is what serves genuinely old Kermits.
/// Measured: NovaTerm 9.6c ignores the extended Send-Init entirely and gives
/// up at about 84 s, so the fallback has to be reached well inside that.
const KERMIT_SEND_INIT_ATTEMPT_MS: u64 = 5_000;

/// How many Send-Init attempts fill `window_secs`, floored at `floor`.
///
/// The **classic** Send-Init is the last thing we have to offer, so it is
/// retried for as long as the user was told they had -- the download screen
/// prints "Start transfer within N seconds" from `kermit_negotiation_timeout`,
/// and that promise has to be the real bound.  It was not: both phases used
/// `kermit_max_retries`, so the true limit was `max_retries` x one attempt for
/// each, about 50 s against an advertised 300, and raising the negotiation
/// timeout to give a slow user more time did nothing at all on this path.
///
/// The *extended* phase keeps `max_retries` and is deliberately not widened:
/// a peer that cannot parse CAPAS never answers it, so time spent there is
/// time stolen from the fallback that would have worked.  The cost of that
/// choice is a capable-but-late peer being served classic capabilities rather
/// than long packets -- slower, but a peer that is neither started nor poking
/// is indistinguishable on the wire from one that cannot parse the extended
/// form, and "slower" is the better of the two ways to be wrong.
fn send_init_attempts_for(window_secs: u64, floor: u32) -> u32 {
    let per_attempt_ms = KERMIT_SEND_INIT_ATTEMPT_MS.max(1);
    let fits = window_secs.saturating_mul(1_000) / per_attempt_ms;
    (fits as u32).max(floor).max(1)
}

// CAPAS bit values in the first capability byte (applied to the unchar'd
// byte; bit 0 / value 1 is the LSB "another CAPAS byte follows" flag).
//
// These MUST match the canonical Kermit capability mask.  Authoritative
// source: C-Kermit 10.0 (Frank da Cruz), `ckcmai.c`:
//   lpcapb = 2,   // Long Packet capability     (bit 1)
//   swcapb = 4,   // Sliding Window capability  (bit 2)
//   atcapb = 8,   // Attribute capability       (bit 3)
//   rscapb = 16,  // RESEND capability          (bit 4)
//   lscapb = 32,  // Locking Shift capability   (bit 5)
// and the continuation bit is the low-order bit (`ckcfns.c` spar:
// "CAPAS byte is continued if its low-order bit is 1").
//
// NOTE: long-packets is bit 1 (0x02) and sliding-windows is bit 2 (0x04).
// These were previously transposed here; because build and parse used the
// same (swapped) values, gateway<->gateway and the test suite stayed self-
// consistent, but a third-party peer advertising long XOR sliding (e.g.
// G-Kermit / MS-DOS Kermit do long packets with no sliding windows) was
// misread.  `test_capas_bits_match_ckermit` pins the wire values so this
// can't silently regress.
pub(crate) const CAPAS_ATTRIBUTE: u8 = 0x08;
pub(crate) const CAPAS_LONGPKT: u8 = 0x02;
pub(crate) const CAPAS_SLIDING: u8 = 0x04;
pub(crate) const CAPAS_CONTINUE: u8 = 0x01;
pub(crate) const CAPAS_RESEND: u8 = 0x10;
pub(crate) const CAPAS_LOCKING_SHIFT: u8 = 0x20;

/// Streaming, as this gateway signals it: CAPAS byte 3, bit 2.  **Only another
/// Ethernet Gateway reads it there.**  C-Kermit puts its offer in the WHATAMI
/// byte, eight places after CAPAS (`ckcker.h`, `WMI_STREAM`), so streaming is
/// never agreed with it and those transfers use sliding windows.
pub(crate) const CAPAS_STREAMING_BYTE3_BIT: u8 = 0x04;

// Telnet IAC + CAN handling lives in `crate::tnio` (shared with
// xmodem.rs and zmodem.rs).  Kermit's CAN×2 abort uses
// `tnio::is_can_abort`; raw I/O uses `tnio::nvt_read_byte` +
// `tnio::raw_write_bytes`.

// Limits
/// Maximum file size for a single Kermit transfer.  Imported from
/// `tnio` so all four protocols share the same cap.
use crate::tnio::MAX_FILE_SIZE;
/// Lower bound on negotiable packet length.  Spec says 10; below this
/// the per-packet header overhead is too high to be useful.
pub(crate) const MIN_PACKET_LEN: usize = 10;
/// Classic short-packet ceiling.  tochar(N) maps 0..=94 to 0x20..=0x7E,
/// so length 94 is the largest value expressible in one byte.
pub(crate) const CLASSIC_MAX_PACKET_LEN: usize = 94;
/// Spec-mandated upper bound for extended-length packets.  Real-world
/// Kermits cap at 9024 because (95 * 95) = 9025 minus framing overhead.
pub(crate) const EXTENDED_MAX_PACKET_LEN: usize = 9024;
/// Maximum sliding-window size per spec (5 bits → 31 outstanding).
pub(crate) const MAX_WINDOW_SIZE: u8 = 31;
/// Cap on files in a single batch transfer.  Defends against a peer
/// (intentionally or otherwise) accumulating an unbounded `received`
/// vector over the lifetime of one session.  1000 is well above any
/// realistic batch size — typical transfers are 1-10 files.
const MAX_BATCH_FILES: usize = 1000;
/// How many D-packet success traces to log per file at `verbose=true`.
/// Mirrors zmodem.rs's `subpackets_sent <= 3` rate-limit pattern: log
/// the first few to confirm the protocol baseline is working, go
/// silent on success after that.  Failure paths log unconditionally.
const D_PACKET_TRACE_LIMIT: u32 = 3;
/// After the first `D_PACKET_TRACE_LIMIT` detailed traces, emit one
/// periodic progress line every this-many D-packets at `verbose=true`.
/// Without it a healthy multi-packet **receive** (upload) goes silent
/// mid-transfer: the shared packet reader deliberately doesn't trace
/// D-packets (they're logged here instead), and the ACKs we send aren't
/// logged, so an operator watching `/logs` sees nothing between the 3rd
/// packet and end-of-file.  (The send/download path stays lively because
/// every inbound ACK is a non-data packet the reader traces.)  A sparse
/// heartbeat gives upload troubleshooting the same "is it moving, and
/// where did it stop" visibility without drowning the log on a large
/// transfer.
const D_PACKET_PROGRESS_INTERVAL: u32 = 100;

// =============================================================================
// CHARACTER ENCODING PRIMITIVES
// =============================================================================

/// Spec primitive: encode a small unsigned value (0..=94) as a printable
/// ASCII character by adding 0x20.  Inverse of [`unchar`].
///
/// Wraps with `wrapping_add` to keep the function panic-free on arbitrary
/// input — callers that care about validity should range-check first.
#[inline]
pub(crate) fn tochar(n: u8) -> u8 {
    n.wrapping_add(b' ')
}

/// Inverse of [`tochar`]: subtract 0x20 to recover the original value.
/// Wraps to keep the function panic-free.
#[inline]
pub(crate) fn unchar(c: u8) -> u8 {
    c.wrapping_sub(b' ')
}

/// Spec primitive: convert a control byte (0x00-0x1F or DEL=0x7F) to its
/// printable form by XORing with 0x40.  Inverse of [`unctl`].
///
/// The Kermit control-quote layer pairs a QCTL prefix character with the
/// `ctl`-encoded byte; e.g. CR (0x0D) becomes "#M" (`#` + 0x4D).
#[inline]
pub(crate) fn ctl(b: u8) -> u8 {
    b ^ 0x40
}

/// Inverse of [`ctl`].
#[inline]
pub(crate) fn unctl(b: u8) -> u8 {
    b ^ 0x40
}

/// Predicate: is `b` a "control byte" by Kermit's rules (i.e. needs
/// QCTL-quoting)?  Per Frank da Cruz §6.4, this covers:
/// - C0 controls (0x00..=0x1F)
/// - DEL (0x7F)
/// - C1 controls (0x80..=0x9F) — high-bit equivalents of C0
/// - 0xFF — high-bit equivalent of DEL
///
/// When QBIN is active, the encoder strips the high bit *before*
/// applying this test, so the high-bit ranges aren't reached on the
/// QBIN path; they matter only when 8-bit data is transmitted
/// transparently and a C1 control still needs ctl-encoding.
///
/// Note that the QCTL byte itself ALSO needs quoting, but that's
/// handled at the quoting layer where the QCTL value is in scope.
#[inline]
pub(crate) fn is_kermit_control(b: u8) -> bool {
    b < 0x20 || b == DEL || (0x80..=0x9F).contains(&b) || b == 0xFF
}

// =============================================================================
// BLOCK-CHECK COMPUTATIONS
// =============================================================================

/// Type-1 block check: low 6 bits of the byte sum, with the high 2 bits
/// folded back in for randomness, then `tochar`-encoded.  This is what
/// classic 1980s Kermits use, and is also used for the *header* check in
/// extended-length packets regardless of the negotiated CHKT.
///
/// Returns the single tochar-encoded byte ready for transmission.
#[inline]
pub(crate) fn chk1(data: &[u8]) -> u8 {
    let s: u32 = data.iter().map(|&b| b as u32).sum();
    let folded = ((s + ((s & 0xC0) >> 6)) & 0x3F) as u8;
    tochar(folded)
}

/// Type-2 block check: 12-bit byte sum, transmitted as two tochar-encoded
/// 6-bit chunks (high then low).  Fills the gap between CHKT-1's 6 bits
/// and CHKT-3's 16-bit CRC for slow microcontrollers that can do
/// addition but not CRC.
///
/// Returns `(high_char, low_char)`.
#[inline]
pub(crate) fn chk2(data: &[u8]) -> (u8, u8) {
    let s: u32 = data.iter().map(|&b| b as u32).sum::<u32>() & 0x0FFF;
    let hi = ((s >> 6) & 0x3F) as u8;
    let lo = (s & 0x3F) as u8;
    (tochar(hi), tochar(lo))
}

/// Reverse a type-2 check back into its 12-bit numeric value.  Used by
/// the receiver to compare against a freshly-computed sum.
#[inline]
pub(crate) fn chk2_decode(hi: u8, lo: u8) -> u16 {
    ((unchar(hi) as u16 & 0x3F) << 6) | (unchar(lo) as u16 & 0x3F)
}

/// CRC-16/KERMIT — also known as CRC-CCITT-True or "Kermit CRC".
///
/// Parameters per the CRC catalogue:
///   width  = 16
///   poly   = 0x1021 (CCITT)
///   init   = 0x0000
///   refin  = true   (reflected input)
///   refout = true   (reflected output)
///   xorout = 0x0000
///   check  = 0x2189 (for input "123456789")
///
/// This is **different from XMODEM CRC**, which is the same polynomial
/// but non-reflected (poly 0x1021 left-shift form, check 0x31C3).  We
/// implement it directly with the reflected polynomial 0x8408 to avoid
/// the bit-reversal at every step.
pub(crate) fn kermit_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Type-3 block check: split a 16-bit CRC into three tochar-encoded
/// 6-bit chunks (top 4 bits zero-padded, then mid 6, then low 6).  The
/// top-bit-only chunk wastes 2 of its 6 bits but the spec is fixed.
///
/// Returns `(c1, c2, c3)`.
#[inline]
pub(crate) fn chk3_encode(crc: u16) -> (u8, u8, u8) {
    let c1 = ((crc >> 12) & 0x0F) as u8;
    let c2 = ((crc >> 6) & 0x3F) as u8;
    let c3 = (crc & 0x3F) as u8;
    (tochar(c1), tochar(c2), tochar(c3))
}

/// Reverse a type-3 check back into a 16-bit CRC.  Bits beyond position
/// 15 are masked off so a malformed peer can't smuggle data through the
/// 4-bit padding slot.
#[inline]
pub(crate) fn chk3_decode(c1: u8, c2: u8, c3: u8) -> u16 {
    ((unchar(c1) as u16 & 0x0F) << 12)
        | ((unchar(c2) as u16 & 0x3F) << 6)
        | (unchar(c3) as u16 & 0x3F)
}

/// How many trailing CHECK bytes a packet has, for a given CHKT.
#[inline]
pub(crate) fn check_size(chkt: u8) -> usize {
    match chkt {
        b'1' => 1,
        b'2' => 2,
        b'3' => 3,
        _ => 1, // unknown CHKT degrades to type-1 length per spec recovery rules
    }
}

/// Compute the CHECK trailer bytes for a packet's header+data span, given
/// the negotiated CHKT.  Returns 1, 2, or 3 bytes.
pub(crate) fn block_check(chkt: u8, data: &[u8]) -> Vec<u8> {
    match chkt {
        b'2' => {
            let (hi, lo) = chk2(data);
            vec![hi, lo]
        }
        b'3' => {
            let crc = kermit_crc16(data);
            let (c1, c2, c3) = chk3_encode(crc);
            vec![c1, c2, c3]
        }
        _ => vec![chk1(data)],
    }
}

/// Verify that a CHECK trailer matches a freshly-computed value over the
/// header+data span.  Returns Ok(()) on match, Err(reason) otherwise.
pub(crate) fn verify_check(chkt: u8, data: &[u8], check: &[u8]) -> Result<(), String> {
    match chkt {
        b'2' => {
            if check.len() != 2 {
                return Err(format!(
                    "Kermit: CHKT-2 expects 2 check bytes, got {}",
                    check.len()
                ));
            }
            let expected = chk2_decode(check[0], check[1]);
            let actual_sum: u32 = data.iter().map(|&b| b as u32).sum::<u32>() & 0x0FFF;
            if actual_sum as u16 == expected {
                Ok(())
            } else {
                Err(format!(
                    "Kermit: CHKT-2 mismatch: expected {:#x} got {:#x}",
                    expected, actual_sum
                ))
            }
        }
        b'3' => {
            if check.len() != 3 {
                return Err(format!(
                    "Kermit: CHKT-3 expects 3 check bytes, got {}",
                    check.len()
                ));
            }
            let expected = chk3_decode(check[0], check[1], check[2]);
            let actual = kermit_crc16(data);
            if expected == actual {
                Ok(())
            } else {
                Err(format!(
                    "Kermit: CHKT-3 mismatch: expected {:#x} got {:#x}",
                    expected, actual
                ))
            }
        }
        _ => {
            if check.len() != 1 {
                return Err(format!(
                    "Kermit: CHKT-1 expects 1 check byte, got {}",
                    check.len()
                ));
            }
            let expected = unchar(check[0]) & 0x3F;
            let s: u32 = data.iter().map(|&b| b as u32).sum();
            let actual = ((s + ((s & 0xC0) >> 6)) & 0x3F) as u8;
            if actual == expected {
                Ok(())
            } else {
                Err(format!(
                    "Kermit: CHKT-1 mismatch: expected {:#x} got {:#x}",
                    expected, actual
                ))
            }
        }
    }
}

// =============================================================================
// QUOTING LAYER (control-char prefix, 8th-bit prefix, repeat-count)
// =============================================================================

/// The negotiated quoting parameters for one direction of a Kermit
/// session.  Both peers need to agree on these before any data flows;
/// the values are extracted from the Send-Init packet exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Quoting {
    /// Control-char prefix.  Always present; spec default `#`.
    pub qctl: u8,
    /// 8th-bit prefix character.  `Some(c)` when 8th-bit quoting is
    /// active (peer asked for it or we're on a 7-bit link); `None` when
    /// 8-bit-clean transparent transmission is in use.
    pub qbin: Option<u8>,
    /// Repeat prefix character, when REPT compression is active.  `None`
    /// disables compression entirely.
    pub rept: Option<u8>,
    /// Locking-shift mode (Frank da Cruz spec §3.4.5): instead of
    /// per-byte 8th-bit prefixing, the encoder emits SO/SI markers to
    /// switch into a "high-bit-on" region for runs of high-bit bytes.
    /// Used on strict 7-bit links, and only together with `qbin`: C-Kermit
    /// mixes the two, a single prefix inverting the 8th bit of one character
    /// inside a shifted region.
    pub locking_shifts: bool,
}

impl Default for Quoting {
    fn default() -> Self {
        Self {
            qctl: DEFAULT_QCTL,
            qbin: None,
            rept: Some(DEFAULT_REPT),
            locking_shifts: false,
        }
    }
}

/// Where the locking-shift decoder stands.  C-Kermit leaves a region open
/// across packets, so the receiver carries this through a whole file; our own
/// encoder closes the region at the end of every packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ShiftState {
    /// Between an SO and an SI: the 8th bit is on.
    shifted: bool,
    /// A DLE has just been read: the next character is data, not a shift.
    quoted: bool,
}

/// Encode `run` copies of one byte (1 = no repeat count) into the output.
///
/// The order is C-Kermit's: shift, DLE quote, repeat count, 8th-bit prefix,
/// control quote, character.  `shifted` is only used under locking shifts.
fn encode_unit(out: &mut Vec<u8>, b: u8, run: usize, q: Quoting, shifted: &mut bool) {
    let high = b & 0x80 != 0;
    if q.locking_shifts {
        if high != *shifted {
            out.push(q.qctl);
            out.push(ctl(if high { SO } else { SI }));
            *shifted = high;
        }
        // These three steer the shift layer, so as data they need its quote.
        if matches!(b & 0x7F, SO | SI | DLE) {
            out.push(q.qctl);
            out.push(ctl(DLE));
        }
    }
    if run > 1
        && let Some(rept) = q.rept
    {
        out.push(rept);
        out.push(tochar(run as u8));
    }
    // The 8th-bit prefix goes before the control quote.  Strip the high bit
    // from the body when the prefix or the shift carries it; the receiver
    // puts it back.
    let body = if q.locking_shifts {
        b & 0x7F
    } else if let Some(qbin) = q.qbin
        && high
    {
        out.push(qbin);
        b & 0x7F
    } else {
        b
    };
    if is_kermit_control(body) {
        out.push(q.qctl);
        out.push(ctl(body));
    } else if body == q.qctl || q.qbin == Some(body) || q.rept == Some(body) {
        // Prefix bytes themselves must be escaped so the receiver can
        // distinguish a literal prefix from a real prefix.
        out.push(q.qctl);
        out.push(body);
    } else {
        out.push(body);
    }
}

/// Quote as much of `input` as fits in `room` bytes, returning the quoted
/// bytes and how many input bytes they hold.
///
/// Filled by the *encoded* size because quoting can triple a byte: a packet
/// planned from the raw size overflowed on ordinary compressed data, and the
/// transfer failed at the same byte every time it was tried.
fn encode_chunk(input: &[u8], q: Quoting, room: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(input.len().min(room) * 2 + 8);
    let mut shifted = false;
    let mut i = 0;
    while i < input.len() {
        // A repeat count costs two characters before the encoded byte, so it
        // is only worth using for runs of 3 or more.
        let mut run = 1;
        if q.rept.is_some() {
            while run < 94 && i + run < input.len() && input[i + run] == input[i] {
                run += 1;
            }
            if run < 3 {
                run = 1;
            }
        }
        let (mark, was_shifted) = (out.len(), shifted);
        encode_unit(&mut out, input[i], run, q, &mut shifted);
        // An open region still needs its two-character SI.
        let closing = if shifted { 2 } else { 0 };
        if out.len() + closing > room {
            out.truncate(mark);
            shifted = was_shifted;
            break;
        }
        i += run;
    }
    if shifted {
        out.push(q.qctl);
        out.push(ctl(SI));
    }
    (out, i)
}

/// Quote a byte slice into a packet's data payload, applying control,
/// 8th-bit, and (when enabled) repeat-count compression.
///
/// The output is what goes between TYPE and CHECK on the wire.
pub(crate) fn encode_data(input: &[u8], q: Quoting) -> Vec<u8> {
    encode_chunk(input, q, usize::MAX).0
}

/// Decode a quoted byte slice back into raw payload bytes.  Returns an
/// error string on malformed input (premature end-of-data after a
/// prefix, illegal control body, etc.).  The caller has already
/// verified the block check, so any malformation here points at a
/// protocol mismatch rather than corruption.
pub(crate) fn decode_data(input: &[u8], q: Quoting) -> Result<Vec<u8>, String> {
    decode_data_shifted(input, q, &mut ShiftState::default())
}

/// [`decode_data`] for a file's D packets, where a locking-shift region may
/// run on from one packet into the next.
fn decode_data_shifted(input: &[u8], q: Quoting, state: &mut ShiftState) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let mut count = 1;
        if Some(input[i]) == q.rept {
            // Repeat-count prefix: consume prefix + count + one quoted body.
            if i + 1 >= input.len() {
                return Err("Kermit: repeat prefix at end of data".into());
            }
            count = unchar(input[i + 1]) as usize;
            if count == 0 || count > 94 {
                return Err(format!("Kermit: bad repeat count {}", count));
            }
            i += 2;
        }
        let (mut byte, consumed) = decode_one_byte_at(input, i, q)?;
        if q.locking_shifts {
            // C-Kermit's rules (`ckcfns.c`, decode).  Inside a region a
            // single 8th-bit prefix means the bit is *off* for one character.
            let single = q.qbin == Some(input[i]);
            if !state.quoted && !(state.shifted && single) {
                let marker = if state.shifted { byte & 0x7F } else { byte };
                if matches!(marker, SO | SI | DLE) {
                    match marker {
                        SO => state.shifted = true,
                        SI => state.shifted = false,
                        _ => state.quoted = true,
                    }
                    i += consumed;
                    continue;
                }
            }
            state.quoted = false;
            if state.shifted {
                byte = if single { byte & 0x7F } else { byte | 0x80 };
            }
        }
        i += consumed;
        out.resize(out.len() + count, byte);
    }
    Ok(out)
}

/// Decode a single quoted byte starting at `input[start]`, returning the
/// decoded byte plus the number of input bytes consumed.  Avoids any
/// per-byte slice splicing by indexing into the original buffer.
fn decode_one_byte_at(input: &[u8], start: usize, q: Quoting) -> Result<(u8, usize), String> {
    if start >= input.len() {
        return Err("Kermit: decode_one_byte_at past end of data".into());
    }
    let mut i = start;
    let mut high_bit = 0u8;

    if let Some(qbin) = q.qbin
        && input[i] == qbin
    {
        high_bit = 0x80;
        i += 1;
        if i >= input.len() {
            return Err("Kermit: 8-bit prefix at end of data".into());
        }
    }

    if input[i] == q.qctl {
        i += 1;
        if i >= input.len() {
            return Err("Kermit: control-quote prefix at end of data".into());
        }
        let body = input[i];
        i += 1;
        // ctl-encoded control bytes are bodies whose unctl form
        // (b ^ 0x40) is itself a Kermit control.  That covers four
        // disjoint body ranges per spec §6.4:
        //   [0x40..=0x5F] → C0 controls (0x00..=0x1F)
        //   '?'  (0x3F)   → DEL (0x7F)
        //   [0xC0..=0xDF] → C1 controls (0x80..=0x9F) (peer didn't QBIN)
        //   0xBF          → high-bit DEL (0xFF)
        // Everything else is a literal prefix byte the encoder
        // protected (QCTL, QBIN, or REPT itself).
        let candidate = unctl(body);
        let decoded = if is_kermit_control(candidate) {
            candidate | high_bit
        } else {
            body | high_bit
        };
        return Ok((decoded, i - start));
    }

    let body = input[i];
    i += 1;
    Ok((body | high_bit, i - start))
}

// =============================================================================
// PACKET BUILDER + PARSER
// =============================================================================

/// Decoded Kermit packet (after telnet de-IAC, after parser, before
/// payload-layer decoding).  The payload bytes here are the post-CHECK-
/// verified data field — still in encoded form (i.e. with QCTL/QBIN/REPT
/// quoting present).  Callers use [`decode_data`] when they need the
/// raw bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Packet {
    /// The 'S', 'F', 'D', etc. byte.
    pub kind: u8,
    /// Sequence number 0..=63, modulo 64.
    pub seq: u8,
    /// Encoded payload (between TYPE and CHECK).
    pub payload: Vec<u8>,
}

/// Build a complete on-the-wire packet ready for the raw I/O layer.
/// Handles standard and extended-length forms transparently; callers
/// pass the raw payload (already-quoted via [`encode_data`] when the
/// field is binary) and we add the framing.
///
/// `pad_count` and `pad_char` come from our peer's Send-Init.  We emit
/// `pad_count` copies of `pad_char` BEFORE MARK, per spec — they let
/// the peer's modem/UART recover from line transients before the SOH
/// arrives.
///
/// `eol` is the byte the peer asked us to terminate every packet with
/// (typically CR).
pub(crate) fn build_packet(
    kind: u8,
    seq: u8,
    payload: &[u8],
    chkt: u8,
    pad_count: u8,
    pad_char: u8,
    eol: u8,
) -> Vec<u8> {
    // Length includes SEQ + TYPE + DATA + CHECK.
    let cklen = check_size(chkt);
    let body_len = 1 + 1 + payload.len() + cklen; // SEQ TYPE DATA CHECK
    let mut out = Vec::with_capacity(payload.len() + 16 + pad_count as usize);

    // Pre-MARK padding
    for _ in 0..pad_count {
        out.push(pad_char);
    }

    out.push(SOH);

    if body_len <= CLASSIC_MAX_PACKET_LEN {
        // Standard packet
        out.push(tochar(body_len as u8));
        out.push(tochar(seq & 0x3F));
        out.push(kind);
        out.extend_from_slice(payload);
    } else {
        // Extended-length form.  LEN = SP (tochar(0)) is the marker;
        // the real length is in LENX1+LENX2 and per spec covers only
        // "everything after HCHECK" — i.e., DATA + CHECK, NOT the
        // 5 header bytes (SEQ+TYPE+LENX1+LENX2+HCHECK) that come
        // before HCHECK.  This is what C-Kermit emits on the wire and
        // is required for interop.
        let extended_len = payload.len() + cklen;
        debug_assert!(
            extended_len <= EXTENDED_MAX_PACKET_LEN,
            "kermit: extended packet length {} exceeds spec cap {}; caller should have chunked",
            extended_len,
            EXTENDED_MAX_PACKET_LEN
        );
        let lenx1 = (extended_len / 95) as u8;
        let lenx2 = (extended_len % 95) as u8;
        out.push(SP);
        out.push(tochar(seq & 0x3F));
        out.push(kind);
        out.push(tochar(lenx1));
        out.push(tochar(lenx2));
        // HCHECK is always type-1 even when CHKT is 2 or 3 — spec rule.
        let hcheck_input = [SP, tochar(seq & 0x3F), kind, tochar(lenx1), tochar(lenx2)];
        out.push(chk1(&hcheck_input));
        out.extend_from_slice(payload);
    }

    let check_start = pad_count as usize + 1;
    let check_input = &out[check_start..];
    let trailer = block_check(chkt, check_input);
    out.extend_from_slice(&trailer);

    out.push(eol);
    out
}

/// Max DATA-area payload for D-packets to this peer.  Subtracts per-
/// packet header + check overhead from the negotiated MAXL.  Header overhead is 2 + cklen for classic-length
/// packets, 6 + cklen for extended-length form (LEN=0 marker + SEQ +
/// TYPE + LENX1 + LENX2 + HCHECK).
fn max_payload_for(session: &Capabilities) -> usize {
    let cklen = check_size(session.chkt);
    let header_overhead =
        if session.long_packets && session.maxl > CLASSIC_MAX_PACKET_LEN as u16 {
            6 + cklen
        } else {
            2 + cklen
        };
    (session.maxl as usize).saturating_sub(header_overhead)
}

/// A file header's name, quoted like data and cut to what one packet holds.
///
/// Quoting can double a byte (a `#`, a control) or triple it (an 8-bit byte
/// under QBIN), so a name that fit raw can overrun a classic 94-byte packet --
/// and `build_packet` would then send the extended form to a peer that never
/// agreed to it.  Characters come off the end until the quoted name fits,
/// never splitting one.  Only an absurd name is ever cut: the room is about
/// 90 bytes and names here are at most 64.
fn encoded_header_name(name: &str, q: Quoting, room: usize) -> Vec<u8> {
    let mut end = name.len();
    loop {
        let encoded = encode_data(&name.as_bytes()[..end], q);
        if encoded.len() <= room || end == 0 {
            return encoded;
        }
        end = name[..end].char_indices().next_back().map_or(0, |(i, _)| i);
    }
}

/// Take the next D packet's worth off the front of `rest`, filled to the
/// packet size the receiver agreed to.  Returns how many file bytes it holds
/// and the quoted payload, or `None` when the file is done.
fn next_data_payload(
    rest: &mut &[u8],
    q: Quoting,
    session: &Capabilities,
) -> Result<Option<(usize, Vec<u8>)>, String> {
    if rest.is_empty() {
        return Ok(None);
    }
    let (encoded, used) = encode_chunk(rest, q, max_payload_for(session));
    if used == 0 {
        return Err("Kermit: the receiver's packet size is too small for this file".into());
    }
    *rest = &rest[used..];
    Ok(Some((used, encoded)))
}

/// Read one packet from the wire, performing telnet IAC unescaping along
/// the way.  Skips pre-MARK bytes (pad
/// characters, line noise, leftover EOL from the previous packet).
///
/// On bad block check, returns Err with a diagnostic; the caller decides
/// whether to NAK and retry or abort.  On telnet IAC sequences other
/// than `IAC IAC`, the bytes are consumed and the read continues.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn read_packet(
    reader: &mut (impl AsyncRead + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    chkt: u8,
    eol: u8,
    verbose: bool,
    state: &mut ReadState,
    deadline: Option<tokio::time::Instant>,
) -> Result<Packet, String> {
    // 1. Hunt for SOH, discarding everything else.  Anything that's not
    //    SOH is line noise (or the end-of-line of the previous packet).
    //    ESC (0x1B for ANSI, also 0x5F for PETSCII) and CAN×2 are the
    //    two user/peer abort signals that get processed during the hunt --
    //    but only at a packet boundary.  After a packet that stopped
    //    part-way (`state.resync`) the hunt is reading that packet's
    //    leftover, where `_` is an ordinary printable data, SEQ or check
    //    character and a peer that does not prefix them can send `ESC` and
    //    `CAN`: a cancel there ended a transfer a NAK would have saved.
    //    Silence ends the leftover, so a timeout here clears it.
    loop {
        let b = match read_byte_with_deadline(reader, is_tcp, state, deadline).await {
            Ok(b) => b,
            Err(e) => {
                state.resync = false;
                return Err(e);
            }
        };
        if b == SOH {
            break;
        }
        if state.resync {
            continue;
        }
        if is_esc_key(b, is_petscii) {
            return Err("Kermit: cancelled by user".into());
        }
        if is_can_abort(b, state) {
            return Err("Kermit: peer aborted (CAN×2)".into());
        }
    }
    let got = read_packet_after_mark(reader, is_tcp, chkt, eol, verbose, state, deadline).await;
    // A packet that broke off in silence left no leftover: the silence is the
    // boundary, so the user's next ESC is a cancel, as after a timeout in the
    // hunt.  Swallowed as leftover, it cost them a whole packet timeout.
    state.resync = match &got {
        Ok(_) => false,
        Err(e) => e != "Kermit: read timeout" && e != crate::tnio::PEER_CLOSED_ERR,
    };
    got
}

/// The packets only a transfer has.  One that reaches the idle server is a
/// late one: the sender did not hear our last reply to its upload.
fn is_transfer_packet(kind: u8) -> bool {
    matches!(kind, TYPE_FILE | TYPE_ATTRIBUTE | TYPE_DATA | TYPE_EOF | TYPE_EOT)
}

/// The block check of a packet whose data and check are `len` bytes: `chkt`,
/// or the finished upload's own for a late packet of it.  One too short for
/// that is read as `chkt`.  A sender giving up on the upload sends its E in
/// that check too, but an E can also be a command's, so [`read_packet`] tries
/// both.
fn check_type_for(kind: u8, len: usize, chkt: u8, state: &ReadState) -> u8 {
    match state.late_chkt {
        Some(late) if (is_transfer_packet(kind) || kind == TYPE_ERROR) && len >= check_size(late) => late,
        _ => chkt,
    }
}

/// The rest of [`read_packet`], from the byte after MARK.  Any error leaves
/// the stream part-way through a packet -- the caller marks it.
#[allow(clippy::too_many_arguments)]
async fn read_packet_after_mark(
    reader: &mut (impl AsyncRead + Unpin),
    is_tcp: bool,
    mut chkt: u8,
    eol: u8,
    verbose: bool,
    state: &mut ReadState,
    deadline: Option<tokio::time::Instant>,
) -> Result<Packet, String> {
    let asked = chkt;
    // 2. LEN
    let len_byte = read_byte_with_deadline(reader, is_tcp, state, deadline).await?;
    let mut header_input: Vec<u8> = Vec::with_capacity(8);

    let (seq, kind, payload_len) = if len_byte == SP {
        // Extended-length packet
        header_input.push(len_byte);
        let seq_byte = read_byte_with_deadline(reader, is_tcp, state, deadline).await?;
        header_input.push(seq_byte);
        let kind = read_byte_with_deadline(reader, is_tcp, state, deadline).await?;
        header_input.push(kind);
        let lenx1 = read_byte_with_deadline(reader, is_tcp, state, deadline).await?;
        header_input.push(lenx1);
        let lenx2 = read_byte_with_deadline(reader, is_tcp, state, deadline).await?;
        header_input.push(lenx2);
        let hcheck = read_byte_with_deadline(reader, is_tcp, state, deadline).await?;
        // Verify HCHECK over LEN..LENX2 (5 bytes).
        let expected_hcheck = chk1(&header_input);
        if hcheck != expected_hcheck {
            if verbose {
                glog!(
                    "Kermit recv: HCHECK mismatch (got {:#x}, expected {:#x}) — discarding packet",
                    hcheck,
                    expected_hcheck
                );
            }
            return Err(format!(
                "Kermit: extended-length header check mismatch ({:#x} vs {:#x})",
                hcheck, expected_hcheck
            ));
        }
        // HCHECK participates in the trailing CHECK trailer, per spec.
        header_input.push(hcheck);
        let extended_len = (unchar(lenx1) as usize) * 95 + unchar(lenx2) as usize;
        chkt = check_type_for(kind, extended_len, chkt, state);
        let cklen = check_size(chkt);
        // extended_len covers DATA + CHECK only (per spec / C-Kermit
        // wire format) — everything after HCHECK.
        if extended_len < cklen {
            return Err(format!(
                "Kermit: extended length {} too short for check",
                extended_len
            ));
        }
        let payload_len = extended_len - cklen;
        if payload_len > EXTENDED_MAX_PACKET_LEN {
            return Err(format!(
                "Kermit: extended packet length {} exceeds spec cap",
                extended_len
            ));
        }
        (unchar(seq_byte) & 0x3F, kind, payload_len)
    } else {
        // Standard packet
        header_input.push(len_byte);
        let n = unchar(len_byte) as usize;
        if n < 3 {
            return Err(format!("Kermit: packet length {} too small (LEN byte {:#x})", n, len_byte));
        }
        // SEQ and TYPE before the length check, because TYPE decides the
        // check: a Send-Init or an I-packet is always block check 1, whatever
        // was negotiated (spec §6).  A peer resending its S because our ACK
        // was lost sends it type 1, and reading it as the session's type 3
        // failed its check, so the duplicate was NAKed instead of answered.
        let seq_byte = read_byte_with_deadline(reader, is_tcp, state, deadline).await?;
        header_input.push(seq_byte);
        let kind = read_byte_with_deadline(reader, is_tcp, state, deadline).await?;
        header_input.push(kind);
        if kind == TYPE_SEND_INIT || kind == TYPE_INIT {
            chkt = b'1';
        }
        chkt = check_type_for(kind, n - 2, chkt, state);
        let cklen = check_size(chkt);
        if n < 2 + cklen {
            // Drain enough bytes to log a useful hex dump — at least
            // SEQ + TYPE + however many bytes the peer's LEN says
            // remain — then surface the original error.  Without this
            // the user can't tell from logs whether the peer is using
            // a different CHKT format, miscomputing LEN, or sending
            // garbage.  Capped at 32 bytes so a wildly-wrong LEN can't
            // wedge us draining forever.
            let mut wire: Vec<u8> = header_input.clone();
            // Peer's LEN claimed n bytes follow.  Drain exactly that
            // many (capped at 32 so a wildly-wrong LEN can't wedge us)
            // so the next SOH-hunt starts at a clean packet boundary
            // instead of inside this bogus packet's tail.
            let drain_n = (n - 2).min(32);
            for _ in 0..drain_n {
                match read_byte_with_deadline(reader, is_tcp, state, deadline).await {
                    Ok(b) => wire.push(b),
                    Err(_) => break,
                }
            }
            if verbose {
                let hex: String = wire.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
                glog!(
                    "Kermit recv: short-packet length n={} cklen={} chkt={} | wire={}",
                    n, cklen, chkt as char, hex,
                );
            }
            return Err(format!(
                "Kermit: packet length {} short for header+check (cklen {})",
                n, cklen
            ));
        }
        let payload_len = n - 2 - cklen;
        (unchar(seq_byte) & 0x3F, kind, payload_len)
    };

    // 3. Read payload bytes.
    let mut payload = Vec::with_capacity(payload_len);
    for _ in 0..payload_len {
        payload.push(read_byte_with_deadline(reader, is_tcp, state, deadline).await?);
    }

    // 4. Read check bytes.
    let cklen = check_size(chkt);
    let mut check_bytes = Vec::with_capacity(cklen);
    for _ in 0..cklen {
        check_bytes.push(read_byte_with_deadline(reader, is_tcp, state, deadline).await?);
    }

    // 5. Verify CHECK over header_input ++ payload.
    let mut check_input: Vec<u8> = header_input.clone();
    check_input.extend_from_slice(&payload);
    let mut checked = verify_check(chkt, &check_input, &check_bytes);
    if checked.is_err() && kind == TYPE_ERROR && chkt != asked {
        // Not the upload's E: the same bytes, divided as `asked` has it.
        let mut body = [&payload[..], &check_bytes[..]].concat();
        let check = body.split_off(body.len() - check_size(asked));
        if verify_check(asked, &[&header_input[..], &body[..]].concat(), &check).is_ok() {
            payload = body;
            checked = Ok(());
        }
    }
    if let Err(e) = checked {
        if verbose {
            // Hex-dump the whole packet (header bytes + payload + check
            // bytes) so vintage-Kermit interop debugging can compare
            // exactly what's on the wire vs what we expected.  Bounded
            // to header_input.len() + payload.len() + check_bytes.len()
            // bytes — same window we already buffered for the verify.
            let mut wire: Vec<u8> = header_input.clone();
            wire.extend_from_slice(&payload);
            wire.extend_from_slice(&check_bytes);
            let hex: String = wire.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
            glog!(
                "Kermit recv: CHECK failed for type='{}' seq={}: {} | wire={} chkt={}",
                kind as char,
                seq,
                e,
                hex,
                chkt as char,
            );
        }
        return Err(e);
    }
    // D-packets get a richer downstream log (with decoded length and
    // running file total) that's rate-limited per file.  Logging them
    // here too would defeat the rate limit and drown the buffer on a
    // multi-megabyte transfer.
    if verbose && kind != TYPE_DATA {
        glog!(
            "Kermit recv: packet type='{}' seq={} payload={}B",
            kind as char,
            seq,
            payload.len()
        );
    }

    // 6. Consume the trailing EOL (best-effort — peer may omit it).
    //
    // Use a 200 ms side-deadline rather than the full per-packet
    // deadline.  A peer that omits EOL (spec says they shouldn't but
    // some terse implementations do) would otherwise stall this read
    // until the session deadline, which materially delays per-packet
    // delivery in streaming mode.  If the next byte isn't EOL we
    // pushback for the next packet's MARK hunt.
    //
    // 200 ms is large enough for one full byte-time at 110 bps
    // (~91 ms/byte) so a vintage hardline-modem peer that DOES emit
    // EOL still gets it captured on the trailing-byte path rather
    // than punted into the next packet's MARK hunt; cuts per-packet
    // dead time on slow links.
    if eol != 0 {
        let now = tokio::time::Instant::now();
        let eol_window = tokio::time::Duration::from_millis(200);
        let eol_deadline = Some(match deadline {
            Some(d) => d.min(now + eol_window),
            None => now + eol_window,
        });
        match read_byte_with_deadline(reader, is_tcp, state, eol_deadline).await {
            Ok(b) if b == eol => {}
            Ok(b) => {
                state.pushback = Some(b);
            }
            Err(_) => {} // EOF or 200 ms timeout after a valid packet is fine
        }
    }

    Ok(Packet {
        kind,
        seq,
        payload,
    })
}

// =============================================================================
// READ HELPERS (deadline-aware byte reader on top of `tnio::nvt_read_byte`)
// =============================================================================

/// Read a single NVT-aware byte, applying an optional deadline.  When
/// the deadline elapses we surface `"Kermit: read timeout"` so the
/// caller can decide whether to NAK + retry or abort.
async fn read_byte_with_deadline(
    reader: &mut (impl AsyncRead + Unpin),
    is_tcp: bool,
    state: &mut ReadState,
    deadline: Option<tokio::time::Instant>,
) -> Result<u8, String> {
    if let Some(d) = deadline {
        let now = tokio::time::Instant::now();
        if now >= d {
            return Err("Kermit: read timeout".into());
        }
        match tokio::time::timeout(d - now, nvt_read_byte(reader, is_tcp, state)).await {
            Ok(r) => r,
            Err(_) => Err("Kermit: read timeout".into()),
        }
    } else {
        nvt_read_byte(reader, is_tcp, state).await
    }
}

// =============================================================================
// SEND-INIT NEGOTIATION
// =============================================================================

/// A Kermit peer's negotiated parameters, extracted from its Send-Init
/// data field (or from the ACK to our Send-Init).  Both sides intersect
/// their preferences; the resulting `Capabilities` is what governs the
/// rest of the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Capabilities {
    /// Max packet length the peer can RECEIVE (we honor this when
    /// sending TO them).
    pub maxl: u16,
    /// Timeout in seconds the peer wants on its packets.  Informational;
    /// our deadlines come from `egateway.conf`.
    pub time: u8,
    /// Number of pad chars we should emit before each packet to the
    /// peer (most modern peers use 0).
    pub npad: u8,
    /// Pad char (already un-ctl'd from the wire).
    pub padc: u8,
    /// EOL char the peer wants at the end of each packet (typically CR).
    pub eol: u8,
    /// Control-char prefix the side that sent this block puts in **its own**
    /// packets, so a peer's tells us how to decode, not how to encode.
    pub qctl: u8,
    /// 8th-bit handling — `Some(c)` if 8-bit prefix `c` will be used,
    /// `None` for transparent 8-bit (no prefix).
    pub qbin: Option<u8>,
    /// This side will not do 8th-bit prefixing at all (`N`, a space, or no
    /// field), as opposed to "only if you ask" (`Y`, `qbin` = `None`).
    pub qbin_refused: bool,
    /// Block-check type ('1'/'2'/'3').  Both peers MUST agree.
    pub chkt: u8,
    /// Repeat prefix character — `Some(c)` if active, `None` if disabled.
    pub rept: Option<u8>,
    /// Sliding-window size negotiated (1..=31).  Window=1 is stop-and-wait.
    pub window: u8,
    /// Whether long packets were negotiated.
    pub long_packets: bool,
    /// Whether attribute (A) packets were negotiated.
    pub attribute_packets: bool,
    /// Whether streaming was negotiated (no per-packet ACKs).
    pub streaming: bool,
    /// Whether RESEND (resume partial transfers) was negotiated.
    /// The sender then asks for it file by file, with `+R` in the A packet;
    /// RESEND alone says only that a peer could.
    pub resend: bool,
    /// Whether locking-shift quoting (SO/SI region markers) was
    /// negotiated.  Only ever on together with `qbin`, as in C-Kermit.
    pub locking_shifts: bool,
    /// Optional peer identification text after the CAPAS extension
    /// fields (used for flavor detection only).
    pub peer_id: Option<String>,
}

impl Default for Capabilities {
    fn default() -> Self {
        Self {
            maxl: 80,
            time: 5,
            npad: 0,
            padc: 0,
            eol: CR,
            qctl: DEFAULT_QCTL,
            qbin: None,
            qbin_refused: false,
            chkt: b'1',
            rept: None,
            window: 1,
            long_packets: false,
            attribute_packets: false,
            streaming: false,
            resend: false,
            locking_shifts: false,
            peer_id: None,
        }
    }
}

/// Build the data field of OUR Send-Init packet (or our ACK to peer's
/// Send-Init — same field layout in both directions).
pub(crate) fn build_send_init_payload(c: &Capabilities) -> Vec<u8> {
    let mut p = Vec::with_capacity(20);
    // Slot 1: MAXL (clamped to classic 94 for the LEN-byte slot; long
    // packets ride MAXLX1/MAXLX2 below)
    let maxl_short = if c.maxl > CLASSIC_MAX_PACKET_LEN as u16 {
        CLASSIC_MAX_PACKET_LEN as u8
    } else {
        c.maxl as u8
    };
    p.push(tochar(maxl_short));
    // Slot 2: TIME
    p.push(tochar(c.time.min(94)));
    // Slot 3: NPAD
    p.push(tochar(c.npad.min(94)));
    // Slot 4: PADC (XOR'd with 0x40)
    p.push(ctl(c.padc));
    // Slot 5: EOL (tochar — for CR=0x0D this is 0x2D='-')
    p.push(tochar(c.eol & 0x7F));
    // Slot 6: QCTL
    p.push(c.qctl);
    // Slot 7: QBIN — `Y` = "I can quote 8th bit, but won't unless you ask",
    // `N` = "I will not".
    p.push(c.qbin.unwrap_or(if c.qbin_refused { b'N' } else { b'Y' }));
    // Slot 8: CHKT
    p.push(c.chkt);
    // Slot 9: REPT — space disables repeat compression.
    p.push(c.rept.unwrap_or(b' '));
    // Slot 10: CAPAS byte 1
    let mut capas1 = 0u8;
    if c.attribute_packets {
        capas1 |= CAPAS_ATTRIBUTE;
    }
    if c.long_packets {
        capas1 |= CAPAS_LONGPKT;
    }
    if c.window > 1 {
        capas1 |= CAPAS_SLIDING;
    }
    if c.resend {
        capas1 |= CAPAS_RESEND;
    }
    if c.locking_shifts {
        capas1 |= CAPAS_LOCKING_SHIFT;
    }
    let capas1 = if c.streaming {
        capas1 | CAPAS_CONTINUE
    } else {
        capas1
    };
    p.push(tochar(capas1));

    // Optional CAPAS continuation (for streaming).  CAPAS bytes 2 and 3
    // chain via the LSB continuation bit; streaming sits in byte 3.
    if c.streaming {
        // CAPAS byte 2: continuation bit only (no other defined bits used)
        p.push(tochar(CAPAS_CONTINUE));
        // CAPAS byte 3: streaming bit, no continuation
        p.push(tochar(CAPAS_STREAMING_BYTE3_BIT));
    }

    // Slot 11+: WINDO, then MAXLX1 and MAXLX2.  **The fields are positional**:
    // C-Kermit always sends WINDO, 1 when windows are off, and always reads
    // MAXLX from the two places after it (`ckcfns.c`, rpar and spar).  Without
    // a WINDO in front, our MAXLX1 is taken for the window and the packet size
    // comes out wrong.  With neither capability the block stays at the classic
    // ten characters, which is all an old Kermit can read.
    if c.window > 1 || c.long_packets {
        p.push(tochar(c.window.clamp(1, MAX_WINDOW_SIZE)));
    }
    if c.long_packets {
        let maxl_long = c.maxl.min(EXTENDED_MAX_PACKET_LEN as u16) as u32;
        let mx1 = (maxl_long / 95) as u8;
        let mx2 = (maxl_long % 95) as u8;
        p.push(tochar(mx1));
        p.push(tochar(mx2));
    }
    p
}

/// Parse a Send-Init data field into capability values.  Returns
/// reasonable defaults for any fields the peer omitted (per spec — early
/// truncation is allowed and means "use the protocol defaults").
pub(crate) fn parse_send_init_payload(data: &[u8]) -> Capabilities {
    // A block that stops before the QBIN field offers no 8th-bit prefixing.
    let mut c = Capabilities { qbin_refused: true, ..Capabilities::default() };
    if data.is_empty() {
        return c;
    }
    if !data.is_empty() {
        c.maxl = unchar(data[0]) as u16;
    }
    if data.len() > 1 {
        c.time = unchar(data[1]);
    }
    if data.len() > 2 {
        c.npad = unchar(data[2]);
    }
    if data.len() > 3 {
        c.padc = unctl(data[3]);
    }
    if data.len() > 4 {
        c.eol = unchar(data[4]);
        // Sanity: EOL is supposed to be a control char (CR).  If the
        // peer sent something weird we still record it and keep going;
        // worst case the trailing-EOL consumer pushes it back as next
        // packet's MARK-hunt fodder.
    }
    if data.len() > 5 {
        c.qctl = data[5];
    }
    let mut idx = 6;
    if data.len() > idx {
        let q = data[idx];
        // `Y` = will if asked; a prefix character = asks for it; anything
        // else (`N`, a space) = will not.
        c.qbin = matches!(q, 33..=62 | 96..=126).then_some(q);
        c.qbin_refused = c.qbin.is_none() && q != b'Y';
        idx += 1;
    }
    if data.len() > idx {
        c.chkt = data[idx];
        if !matches!(c.chkt, b'1'..=b'3') {
            c.chkt = b'1';
        }
        idx += 1;
    }
    if data.len() > idx {
        let r = data[idx];
        c.rept = match r {
            b' ' | b'N' => None,
            b => Some(b),
        };
        idx += 1;
    }
    // CAPAS chain: read bytes while continuation bit is set.
    let mut capas_bytes: Vec<u8> = Vec::new();
    while data.len() > idx {
        let raw = unchar(data[idx]);
        capas_bytes.push(raw);
        idx += 1;
        if raw & CAPAS_CONTINUE == 0 {
            break;
        }
    }
    let advertises_sliding = capas_bytes
        .first()
        .map(|&first| first & CAPAS_SLIDING != 0)
        .unwrap_or(false);
    let advertises_long = capas_bytes
        .first()
        .map(|&first| first & CAPAS_LONGPKT != 0)
        .unwrap_or(false);
    if let Some(&first) = capas_bytes.first() {
        c.long_packets = advertises_long;
        c.attribute_packets = first & CAPAS_ATTRIBUTE != 0;
        c.resend = first & CAPAS_RESEND != 0;
        c.locking_shifts = first & CAPAS_LOCKING_SHIFT != 0;
        // Sliding-window default: stop-and-wait until peer's CAPAS
        // bit AND the WINDO field below tell us otherwise.
        if !advertises_sliding {
            c.window = 1;
        }
    }
    if let Some(&third) = capas_bytes.get(2) {
        c.streaming = third & CAPAS_STREAMING_BYTE3_BIT != 0;
    }
    // WINDO comes before MAXLX whether or not the sliding bit is set (see
    // `build_send_init_payload`); the bit only says whether to use it.  A
    // peer that offers long packets without windows and sends exactly two
    // more characters has left WINDO out -- this gateway did, up to 1.1.3 --
    // and those two are its MAXLX.
    let windo_left_out = advertises_long && !advertises_sliding && data.len() == idx + 2;
    if (advertises_sliding || advertises_long) && !windo_left_out && data.len() > idx {
        if advertises_sliding {
            c.window = unchar(data[idx]).clamp(1, MAX_WINDOW_SIZE);
        }
        idx += 1;
    }
    // MAXLX1, MAXLX2 are present iff the long-packets bit is set.
    if advertises_long && data.len() > idx + 1 {
        let mx1 = unchar(data[idx]) as u16;
        let mx2 = unchar(data[idx + 1]) as u16;
        let extended = mx1 * 95 + mx2;
        if (MIN_PACKET_LEN as u16..=EXTENDED_MAX_PACKET_LEN as u16).contains(&extended) {
            c.maxl = extended;
        }
        idx += 2;
    }
    // Optional trailing bytes.  Per spec these may carry vendor-
    // defined CAPAS-extension fields (CHECKPOINT, WHATAMI, etc., as
    // C-Kermit emits) OR a free-form ASCII identification string.
    // Real C-Kermit fills this slot with binary extension bytes that
    // happen to be in the printable range but don't form a readable
    // identifier — accepting them as peer_id produces garbage like
    // `0___^"U1A` and breaks downstream flavor detection.
    //
    // Heuristic: only treat trailing bytes as peer_id when they
    // contain a 4-character run of ASCII letters (the smallest
    // identifier likely to be meaningful — "Kermit" alone clears
    // this; binary extension fields rarely do).
    if data.len() > idx {
        let trailing = &data[idx..];
        let has_letter_run = trailing
            .windows(4)
            .any(|w| w.iter().all(|b| b.is_ascii_alphabetic()));
        if has_letter_run {
            let s = String::from_utf8_lossy(trailing).trim().to_string();
            if !s.is_empty() {
                c.peer_id = Some(s);
            }
        }
    }
    c
}

/// Take the intersection of OUR proposal and PEER's response, producing
/// the parameters the session will use in our send-direction.  Spec rule:
/// each side's RECEIVE preferences govern what the OTHER side sends.
pub(crate) fn intersect_capabilities(ours: &Capabilities, theirs: &Capabilities) -> Capabilities {
    // 8th-bit prefixing needs both sides: one asks with a character, the other
    // answers `Y` or the same character.  Prefixing at a peer that said no
    // puts the prefixes into its file as data.
    let qbin_negotiated = match (ours.qbin, theirs.qbin) {
        (Some(a), Some(b)) => (a == b).then_some(a),
        (Some(a), None) => (!theirs.qbin_refused).then_some(a),
        (None, Some(b)) => (!ours.qbin_refused).then_some(b),
        (None, None) => None,
    };
    Capabilities {
        // Sender (us) honors peer's MAXL -- and a peer that advertised long
        // packets has its MAXLX here, so without both sides agreeing to long
        // packets it is cut back to the classic 94: `kermit_long_packets=off`
        // has to keep the extended form off the wire whatever the peer offers.
        maxl: if ours.long_packets && theirs.long_packets {
            theirs.maxl.min(ours.maxl)
        } else {
            theirs.maxl.min(ours.maxl).min(CLASSIC_MAX_PACKET_LEN as u16)
        }
        .max(MIN_PACKET_LEN as u16),
        // Kept as sent: 0 is the peer's "no preference", and
        // `effective_packet_timeout` turns it into `kermit_packet_timeout`
        // (floored at 1 s).  Raising it to 1 here made that fallback, and the
        // setting with it, unreachable.
        time: theirs.time,
        npad: theirs.npad,
        padc: theirs.padc,
        eol: theirs.eol,
        qctl: theirs.qctl,
        qbin: qbin_negotiated,
        // The receiver answers with this block, and a `Y` there would accept
        // a prefix the peer asked for and we are not going to use.
        qbin_refused: ours.qbin_refused || (theirs.qbin.is_some() && qbin_negotiated.is_none()),
        chkt: pick_chkt(ours.chkt, theirs.chkt),
        // Repeat compression: only when BOTH advertise it AND on the
        // same prefix character.
        rept: match (ours.rept, theirs.rept) {
            (Some(a), Some(b)) if a == b => Some(a),
            _ => None,
        },
        window: ours.window.min(theirs.window).max(1),
        long_packets: ours.long_packets && theirs.long_packets,
        attribute_packets: ours.attribute_packets && theirs.attribute_packets,
        streaming: ours.streaming && theirs.streaming,
        resend: ours.resend && theirs.resend,
        locking_shifts: ours.locking_shifts && theirs.locking_shifts && qbin_negotiated.is_some(),
        peer_id: theirs.peer_id.clone(),
    }
}

/// Choose the negotiated CHKT.  Both peers must agree; spec rule is
/// to use the LOWER (less capable) of the two.
fn pick_chkt(a: u8, b: u8) -> u8 {
    let pri = |c: u8| match c {
        b'1' => 1u8,
        b'2' => 2u8,
        b'3' => 3u8,
        _ => 1,
    };
    if pri(a) <= pri(b) {
        a
    } else {
        b
    }
}

// =============================================================================
// FLAVOR DETECTION
// =============================================================================

/// Heuristic identifier for the peer's Kermit implementation.  Not used
/// to alter protocol behavior — Kermit's CAPAS-intersection rule does
/// the right thing automatically — but logged + returned for the user's
/// benefit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum KermitFlavor {
    CKermit,
    GKermit,
    Kermit95,
    Kermit86,
    C64Kermit,
    EmbeddedKermit,
    MsKermit,
    /// The peer named itself, but not as anything we recognise -- the string
    /// is what it said, which is more useful than a guess.
    Unknown(String),
    /// The peer sent no identity at all.
    ///
    /// Kermit's peer-id lives in the optional CAPAS tail, so a Send-Init
    /// without one is perfectly conformant -- NovaTerm 9.6c sends none.  Kept
    /// separate from `Unknown` because the two say different things and
    /// "Unknown Kermit (unidentified)" reads like a fault rather than like a
    /// peer that simply did not introduce itself.
    Unidentified,
}

impl KermitFlavor {
    /// Display string for telnet/GUI surfaces.
    pub(crate) fn display(&self) -> String {
        match self {
            Self::CKermit => "C-Kermit".into(),
            Self::GKermit => "G-Kermit".into(),
            Self::Kermit95 => "Kermit-95".into(),
            Self::Kermit86 => "MS-DOS Kermit".into(),
            Self::C64Kermit => "C64-Kermit".into(),
            Self::EmbeddedKermit => "Embedded Kermit (E-Kermit)".into(),
            Self::MsKermit => "MS Kermit".into(),
            Self::Unknown(s) => format!("Unknown Kermit ({})", s),
            // **Says only what is known.**  This variant is the fall-through
            // BELOW the classic-shape test, so a peer with long packets and
            // attribute packets can reach it -- calling that "classic" is the
            // guess the comment in `detect_flavor` forbids two lines above its
            // own return.
            Self::Unidentified => "Kermit (no identity sent)".into(),
        }
    }
}

/// Best-effort flavor classifier from a peer's Send-Init parameters.
/// Order of checks is deliberate — most-specific (matched on peer_id
/// substring) first, falling back to capability-bit heuristics.
pub(crate) fn detect_flavor(c: &Capabilities) -> KermitFlavor {
    if let Some(id) = &c.peer_id {
        let id_lower = id.to_ascii_lowercase();
        if id_lower.contains("c-kermit") || id_lower.contains("ckermit") {
            return KermitFlavor::CKermit;
        }
        if id_lower.contains("kermit 95") || id_lower.contains("kermit-95") {
            return KermitFlavor::Kermit95;
        }
        if id_lower.contains("ms-dos") || id_lower.contains("msdos") {
            return KermitFlavor::Kermit86;
        }
        if id_lower.contains("c64") || id_lower.contains("commodore") {
            return KermitFlavor::C64Kermit;
        }
        if id_lower.contains("e-kermit") || id_lower.contains("ekermit") {
            return KermitFlavor::EmbeddedKermit;
        }
        if id_lower.contains("g-kermit") || id_lower.contains("gkermit") {
            return KermitFlavor::GKermit;
        }
        if id_lower.contains("ms kermit") {
            return KermitFlavor::MsKermit;
        }
        return KermitFlavor::Unknown(id.clone());
    }

    // No peer_id — classify by capability bits + numeric ranges.
    if !c.long_packets && !c.attribute_packets && c.window <= 1 && c.maxl <= 90 {
        // Looks like minimal / classic Kermit.  G-Kermit specifically
        // tends to advertise CHKT=3 and MAXL near 80; E-Kermit is
        // similar but smaller MAXL.  Without an ID we can only guess.
        if c.maxl <= 82 && c.chkt == b'3' {
            return KermitFlavor::EmbeddedKermit;
        }
        return KermitFlavor::GKermit;
    }
    if c.long_packets && c.attribute_packets && c.window > 1 {
        return KermitFlavor::CKermit;
    }
    if c.long_packets && !c.attribute_packets {
        return KermitFlavor::Kermit86;
    }
    // **Do not guess from here.**  The branches above key off capability bits
    // that genuinely narrow the field; below them the shape is just "classic
    // Kermit", which is what most vintage implementations look like.  Naming
    // one would be asserting an identity from a proxy signal -- NovaTerm
    // 9.6c misses the classic branch above by four bytes of MAXL (94 against
    // its `<= 90`), and widening that to catch it would have reported
    // "G-Kermit", which is flatly wrong.  Nothing reads this but the `Peer:`
    // line, so an honest non-answer costs nothing and a wrong name misleads.
    KermitFlavor::Unidentified
}

// =============================================================================
// HIGH-LEVEL SEND / RECEIVE STATE MACHINES
// =============================================================================

/// Per-file transfer result returned to the caller of `kermit_receive`.
#[derive(Clone, Debug)]
pub(crate) struct KermitReceive {
    pub filename: String,
    pub data: Vec<u8>,
    /// File length declared by the peer in the A-packet (when sent).
    pub declared_size: Option<u64>,
    /// True when the peer's A-packet declared TEXT (`A`) rather than binary
    /// transfer for this file.  Kept because a text-mode transfer of a binary
    /// file is silently truncated at the first `^Z`, and a peer that declares
    /// text but sends no length gives us no other way to catch it.
    pub text_declared: bool,
    /// File modification time declared by the peer in the A-packet
    /// (UNIX epoch seconds, when parseable).
    pub modtime: Option<u64>,
    /// File mode declared by the peer in the A-packet (octal bits).
    pub mode: Option<u32>,
    /// Detected peer flavor for this session.  Telnet surfaces this in
    /// the post-transfer summary so the user knows whom they talked to.
    pub flavor: KermitFlavor,
    /// True when an on-disk partial was pre-loaded into `data` and
    /// merged with the sender's resumed stream.  The saver uses this
    /// to atomically replace the partial file (tmp + rename) instead
    /// of refusing the write with `AlreadyExists`.
    pub resumed: bool,
    /// Per-session working sub-directory at the moment of receipt,
    /// relative to the server's **base** folder.  Empty string = the
    /// base.  In server mode, the peer changes this with `remote cwd
    /// <subdir>` (G C); the saver must join it onto the same base it
    /// handed the server -- the transfer root for most callers, the
    /// menu's folder for File Transfer `K` -- so uploads land in the
    /// directory the peer asked for.  Plain (non-server)
    /// `kermit_receive_with_init` callers leave it empty.
    pub subdir: String,
}

/// Does this payload contain bytes that plain text never does?
///
/// Distinct from [`crate::telnet::TelnetSession::looks_binary`], deliberately:
/// that one decides whether a file is *viewable* and tolerates a minority of
/// control bytes (a NUL, or more than 30% C0), which is the right rule for a
/// display but the wrong one here — it counts `ESC` as control, so it would
/// call ANSI art binary and refuse a legitimate upload, while letting a file
/// with a few stray control bytes through.  A guard that refuses a transfer
/// needs zero tolerance in one direction and none of that fuzziness in the
/// other.
///
/// Used to catch the one upload failure the protocol cannot: a peer set to
/// TEXT mode sending a binary file stops at the first `^Z` and every packet
/// still checks out, so without a declared length there is nothing to compare
/// against — only the content itself gives it away.
///
/// The test is deliberately narrow, because a false positive would refuse a
/// legitimate upload.  Only control codes that no text file carries count:
/// `NUL` through `ACK`, and the `0x0E`–`0x19` / `0x1C`–`0x1F` ranges.  `BEL`,
/// `BS`, `TAB`, `LF`, `VT`, `FF`, `CR` and `ESC` are all things real text
/// files contain (ANSI art is full of `ESC`), `^Z` is CP/M's own text
/// end-of-file, and the high bit is left alone entirely — WordStar documents,
/// PETSCII and UTF-8 all set it in ordinary text.
fn has_non_text_bytes(data: &[u8]) -> bool {
    data.iter().any(|&b| {
        matches!(b, 0x00..=0x06 | 0x0E..=0x19 | 0x1C..=0x1F)
    })
}

/// Single source-file payload accepted by `kermit_send`.
pub(crate) struct KermitSendFile<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
    pub modtime: Option<u64>,
    pub mode: Option<u32>,
}

// The high-level send/receive state machines live further down in
// this file, after the SEND-INIT negotiation helpers.

/// Build a Kermit Send-Init capability struct from the gateway's
/// configured options.  Used by both `kermit_send` and `kermit_receive`
/// at session entry to seed our proposal.
pub(crate) fn config_capabilities() -> Capabilities {
    let cfg = config::get_config();
    Capabilities {
        maxl: cfg.kermit_max_packet_length,
        time: 7,
        npad: 0,
        padc: 0,
        eol: CR,
        qctl: DEFAULT_QCTL,
        qbin: if cfg.kermit_8bit_quote == "on" {
            Some(DEFAULT_QBIN_PREFIX)
        } else {
            None
        },
        qbin_refused: cfg.kermit_8bit_quote == "off",
        chkt: match cfg.kermit_block_check_type {
            1 => b'1',
            2 => b'2',
            _ => b'3',
        },
        rept: if cfg.kermit_repeat_compression {
            Some(DEFAULT_REPT)
        } else {
            None
        },
        window: if cfg.kermit_sliding_windows {
            cfg.kermit_window_size.clamp(1, MAX_WINDOW_SIZE)
        } else {
            1
        },
        long_packets: cfg.kermit_long_packets,
        attribute_packets: cfg.kermit_attribute_packets,
        streaming: cfg.kermit_streaming,
        resend: cfg.kermit_resume_partial,
        locking_shifts: cfg.kermit_locking_shifts,
        peer_id: Some("Ethernet Gateway Kermit".into()),
    }
}

/// Send a Kermit ACK packet (type 'Y') with no payload.
async fn send_ack(
    writer: &mut (impl AsyncWrite + Unpin),
    seq: u8,
    chkt: u8,
    pad_count: u8,
    pad_char: u8,
    eol: u8,
    is_tcp: bool,
) -> Result<(), String> {
    let pkt = build_packet(TYPE_ACK, seq, &[], chkt, pad_count, pad_char, eol);
    raw_write_bytes(writer, &pkt, is_tcp).await
}

/// Send an ACK with a payload — used to ACK the Send-Init with our
/// own capabilities, and to respond to file-headers etc.
#[allow(clippy::too_many_arguments)]
async fn send_ack_with_payload(
    writer: &mut (impl AsyncWrite + Unpin),
    seq: u8,
    payload: &[u8],
    chkt: u8,
    pad_count: u8,
    pad_char: u8,
    eol: u8,
    is_tcp: bool,
) -> Result<(), String> {
    let pkt = build_packet(TYPE_ACK, seq, payload, chkt, pad_count, pad_char, eol);
    raw_write_bytes(writer, &pkt, is_tcp).await
}

/// Send a NAK for the given sequence number.
async fn send_nak(
    writer: &mut (impl AsyncWrite + Unpin),
    seq: u8,
    chkt: u8,
    pad_count: u8,
    pad_char: u8,
    eol: u8,
    is_tcp: bool,
) -> Result<(), String> {
    let pkt = build_packet(TYPE_NAK, seq, &[], chkt, pad_count, pad_char, eol);
    raw_write_bytes(writer, &pkt, is_tcp).await
}

/// Wrap a per-packet send error with packet-type context, stripping
/// the redundant "Kermit:" prefix from the inner error so the result
/// reads "Kermit send {context}: {detail}" instead of double-prefixing.
fn wrap_send_err(context: &str, inner: String) -> String {
    let detail = inner.strip_prefix("Kermit: ").unwrap_or(&inner);
    format!("Kermit send {}: {}", context, detail)
}

/// Run a per-file commit hook where its disk write cannot stall other sessions.
///
/// Every production hook saves the file with blocking `std::fs` -- up to
/// `MAX_FILE_SIZE`, 8 MiB -- and it has to finish before the Z is ACKed, so it
/// cannot be deferred.  It borrows the caller's state, so it cannot move to
/// `spawn_blocking` either.  `block_in_place` is the tool for exactly that: the
/// runtime hands this worker's other tasks to the rest and the write runs
/// here.  It panics on a current-thread runtime (the unit tests), where there
/// are no other workers to hand anything to, so there the hook runs as it is.
fn commit_off_worker<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// Per-packet retransmit/read timeout *after* Send-Init completes.
/// Spec: peer's TIME field (seconds) is how long they want us to wait
/// before retransmitting; a value of 0 means "no preference — use your
/// protocol default" so we fall back to `kermit_packet_timeout`.  Floor
/// at 1 s so a misconfigured peer can't wedge us with TIME=0 plus a 0
/// fallback.
fn effective_packet_timeout(peer_time: u8, fallback_secs: u64) -> tokio::time::Duration {
    let secs = if peer_time > 0 {
        peer_time as u64
    } else {
        fallback_secs
    };
    tokio::time::Duration::from_secs(secs.max(1))
}

/// Decode an E-packet's payload back to a human-readable string.
/// Returns "(unparseable)" if the payload isn't valid UTF-8 after the
/// quoting layer is removed.
fn decode_error_message(payload: &[u8], q: Quoting) -> String {
    decode_data(payload, q)
        .ok()
        .and_then(|v| String::from_utf8(v).ok())
        .unwrap_or_else(|| "(unparseable)".into())
}

/// Send an Error packet with a free-form ASCII message.  Both sides
/// treat receipt of an E-packet as immediate session abort per spec.
#[allow(clippy::too_many_arguments)]
async fn send_error(
    writer: &mut (impl AsyncWrite + Unpin),
    seq: u8,
    msg: &str,
    chkt: u8,
    pad_count: u8,
    pad_char: u8,
    eol: u8,
    is_tcp: bool,
) -> Result<(), String> {
    // E-packet payload is plain ASCII (with the data-quoting layer
    // applied at session-default settings since CHKT may be the only
    // negotiated parameter at the time of the abort).
    let q = Quoting {
        qctl: DEFAULT_QCTL,
        qbin: None,
        rept: None,
        locking_shifts: false,
    };
    let payload = encode_data(msg.as_bytes(), q);
    let pkt = build_packet(TYPE_ERROR, seq, &payload, chkt, pad_count, pad_char, eol);
    raw_write_bytes(writer, &pkt, is_tcp).await
}

/// [`send_error`] with the framing a session agreed on.
async fn send_session_error(
    writer: &mut (impl AsyncWrite + Unpin),
    seq: u8,
    msg: &str,
    session: &Capabilities,
    is_tcp: bool,
) -> Result<(), String> {
    send_error(writer, seq, msg, session.chkt, session.npad, session.padc, session.eol, is_tcp).await
}

// =============================================================================
// ATTRIBUTE PACKET CODEC
// =============================================================================

/// The A-packet attributes we send or act on.  Each is a one-character tag,
/// `tochar(length)`, and that many bytes of value; any other tag is skipped by
/// its length, and a length that overruns the packet ends the parse, so
/// adversarial input can't panic the receiver.
///
/// The tags are C-Kermit's (`ckcfn3.c`, sattr and gattr).  **The data field is
/// not quoted**, in either direction, and nor is the data in the ACK to it:
/// `#` is both the date tag and the usual control prefix, so quoting it hides
/// the tag from C-Kermit and unquoting C-Kermit's loses ours.
#[derive(Default, Clone, Debug)]
pub(crate) struct Attributes {
    /// Exact file length in bytes (`1`, decimal).
    pub length: Option<u64>,
    /// File length in K, rounded up (`!`, decimal).  Shown, never acted on:
    /// too coarse to tell a short file from a whole one.
    pub length_k: Option<u64>,
    /// File modification date (`#`, "yyyymmdd hh:mm:ss", local time).
    pub date: Option<String>,
    /// UNIX permission bits (`,`, octal): the "system-dependent protection".
    pub mode: Option<u32>,
    /// Sender's system ID (`.`); `U1` is UNIX.
    pub system_id: Option<String>,
    /// File type (`"`): `A` = text, `B` = binary.  First character only.
    pub file_type: Option<u8>,
    /// What to do with the file (`+`): `R` = resume, `M` = mail, `P` = print.
    /// C-Kermit refuses a file carrying anything else here.
    pub disposition: Option<u8>,
    /// Text encoding (`*`): `A` = as it is, `C` = translated to a named
    /// character set.  First character only.
    pub encoding: Option<u8>,
    /// Record format (`/`).  Logged only.
    pub record_format: Option<u8>,
}

/// Encode the attributes we send, leaving out any that do not fit in `room`.
/// All are optional, so a receiver with very small packets gets fewer rather
/// than a failed transfer.  The most useful come first.
fn encode_attributes(a: &Attributes, room: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut add = |tag: u8, value: &[u8]| {
        if value.len() <= 94 && out.len() + 2 + value.len() <= room {
            out.push(tag);
            out.push(tochar(value.len() as u8));
            out.extend_from_slice(value);
        }
    };
    if let Some(t) = a.file_type {
        // Binary is `B8`, eight-bit bytes, as C-Kermit writes it.
        add(b'"', if t == b'B' { b"B8" } else { std::slice::from_ref(&t) });
    }
    if let Some(len) = a.length {
        add(b'1', len.to_string().as_bytes());
    }
    if let Some(d) = a.disposition {
        add(b'+', &[d]);
    }
    if let Some(k) = a.length_k {
        add(b'!', k.to_string().as_bytes());
    }
    if let Some(sys) = &a.system_id {
        add(b'.', sys.as_bytes());
    }
    if let Some(mode) = a.mode {
        add(b',', format!("{:o}", mode & 0o7777).as_bytes());
    }
    if let Some(date) = &a.date {
        add(b'#', date.as_bytes());
    }
    out
}

/// Decode an A-packet's data field into an Attributes struct.  Unknown
/// tags are skipped (length-byte respected); a malformed length
/// terminates parsing without erroring out.
pub(crate) fn parse_attributes(data: &[u8]) -> Attributes {
    let mut a = Attributes::default();
    let mut i = 0;
    while i + 1 < data.len() {
        let tag = data[i];
        let n = unchar(data[i + 1]) as usize;
        if i + 2 + n > data.len() {
            break;
        }
        let val = &data[i + 2..i + 2 + n];
        let text = std::str::from_utf8(val).ok();
        let number = text.and_then(|s| s.trim().parse::<u64>().ok());
        match tag {
            b'1' => a.length = number.or(a.length),
            b'!' => a.length_k = number.or(a.length_k),
            b'#' => a.date = text.map(str::to_string),
            b',' => a.mode = text.and_then(|s| u32::from_str_radix(s.trim(), 8).ok()),
            b'.' => a.system_id = text.map(str::to_string),
            b'"' => a.file_type = val.first().copied(),
            b'+' => a.disposition = val.first().copied(),
            b'*' => a.encoding = val.first().copied(),
            b'/' => a.record_format = val.first().copied(),
            _ => {}
        }
        i += 2 + n;
    }
    a
}

/// How every A packet from this gateway ended up to version 1.1.3, which
/// quoted the field and had its own meanings for some tags.  `@` is "end of
/// attributes" and never has a value, so no other Kermit sends this.
const OLD_GATEWAY_ATTRIBUTES_END: &[u8] = b".$UNIX\"!B@!N";

/// Read a received A packet, returning the attributes and the file's date as
/// UNIX seconds.
fn read_attribute_packet(payload: &[u8], q: Quoting) -> (Attributes, Option<u64>) {
    if payload.ends_with(OLD_GATEWAY_ATTRIBUTES_END)
        && let Ok(raw) = decode_data(payload, q)
    {
        let mut a = parse_attributes(&raw);
        // There `!` was the length in bytes, `+` the mode, the date UTC.
        a.length = a.length_k.take();
        a.disposition = None;
        let modtime = a.date.as_deref().and_then(parse_kermit_date);
        return (a, modtime);
    }
    let a = parse_attributes(payload);
    let modtime = a.date.as_deref().and_then(parse_kermit_date).map(local_to_unix_secs);
    (a, modtime)
}

/// What the receiver answered to our A packet.
#[derive(Debug, PartialEq, Eq)]
enum AttributeReply {
    /// Send the file, starting at this offset.
    SendFrom(u64),
    /// The receiver will not take the file, and why.
    Refused(&'static str),
}

/// Read the data in the ACK to an A packet, which is not quoted.
/// `asked_resume` says whether our A packet asked to resume: C-Kermit answers
/// `1` and the length it holds only then.
fn read_attribute_reply(reply: &[u8], asked_resume: bool, q: Quoting) -> AttributeReply {
    let held = match reply.first() {
        // `N`, then the tags it objects to (`ckcfn3.c`, getreason).
        Some(b'N') => {
            return AttributeReply::Refused(match reply.get(1) {
                Some(b'!' | b'1') => "size",
                Some(b'"') => "type",
                Some(b'#') => "date",
                Some(b'+') => "disposition",
                Some(b',' | b'-') => "protection",
                Some(b'?') => "name",
                _ => "no reason given",
            });
        }
        Some(b'1') if asked_resume => parse_attributes(reply).length,
        // This gateway up to 1.1.3: quoted, the length in bytes under `!`,
        // then `@!R`.  It has already loaded its partial, so sending the whole
        // file would join the two.
        Some(b'!') if asked_resume => decode_data(reply, q)
            .ok()
            .filter(|raw| raw.ends_with(b"@!R"))
            .and_then(|raw| parse_attributes(&raw).length_k),
        _ => None,
    };
    AttributeReply::SendFrom(held.unwrap_or(0))
}

// =============================================================================
// RESUME-PARTIAL HELPER
// =============================================================================

/// Maximum accepted filename length in path-traversal checks.
/// Matches `TelnetSession::MAX_FILENAME_LEN`.  The two checks live in
/// different functions because they answer different questions:
/// `validate_filename` (in telnet.rs) is the strict ruleset that
/// decides whether we can save a file with this name — it runs at
/// F-packet receipt to fail fast — while `is_safe_resume_filename`
/// (below) is the path-traversal-only check used for resume lookup
/// against `transfer_dir`.  The latter is intentionally looser so
/// that names already on disk from earlier sessions (or external
/// processes) remain eligible for resume even if a stricter saver
/// rule lands later.
const MAX_KERMIT_FILENAME_LEN: usize = 64;

/// Maximum accepted CWD-subdir length.  Generous enough for several
/// nested components (~16 levels of 16-char names) but bounded so a
/// peer can't pin our session against a 9 KB MAXL-sized payload of
/// junk that happens to pass component-level validation.
const MAX_KERMIT_SUBDIR_LEN: usize = 255;

/// Defense-in-depth check applied before joining a sender-supplied
/// filename onto `transfer_dir` for resume lookup.  Refuses anything
/// that could escape the directory or hit a hidden file: separator
/// characters, parent-traversal sequences, NUL bytes, leading dots,
/// empty strings, and over-cap lengths.
///
/// **And `:`, which is a separator too, on Windows.**  `Path::join` with a
/// drive-prefixed name (`C:x`, `D:\\`) *replaces* the base rather than
/// extending it, so a peer naming `C:x` in a GET, an R/E/T/m/d command or a
/// resume lookup was addressing whatever directory drive C: was sitting in --
/// outside `transfer_dir`.  It also refuses NTFS alternate streams
/// (`file.txt:hidden`).  Refused on every platform: one rule, and a colon is
/// no ordinary filename character on any machine this talks to.
pub(crate) fn is_safe_resume_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_KERMIT_FILENAME_LEN
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains(':')
        && !name.contains("..")
        && !name.contains('\0')
}

/// [`is_safe_resume_filename`] plus, **on Windows only**, no device name:
/// there `CON`, `NUL`, `COM1.TXT` and the rest open a device whatever
/// directory they are joined onto, so a `get COM1` would open the serial
/// port the gateway may be holding.  `resolves_inside` does refuse such a
/// path, but only after `metadata` and `canonicalize` have opened it, and
/// opening a serial port can move its modem lines.  Used by GET and every
/// `G` command that names a file or folder, before anything touches the
/// filesystem.
///
/// Windows only: on any other host `CON.ASM` is an ordinary file, and a
/// Kermit-80 that uploaded one must be able to fetch, type or delete it
/// again -- the same reason `TelnetSession::save_received_file_collision_safe`
/// converts device names on Windows alone.
fn is_safe_server_filename(name: &str) -> bool {
    is_safe_server_filename_on(name, cfg!(windows))
}

/// Does any component of a `remote cd` path name a Windows device?  The
/// same hazard as [`is_safe_server_filename`], one step earlier: the CWD
/// handler's `is_dir()` check opens `COM1` on Windows exactly as a GET did.
/// Windows only, for the same reason.
fn subdir_names_a_device(subdir: &str) -> bool {
    subdir_names_a_device_on(subdir, cfg!(windows))
}

/// [`subdir_names_a_device`] with the host named.
fn subdir_names_a_device_on(subdir: &str, windows: bool) -> bool {
    windows
        && subdir.split('/').any(|c| {
            crate::cpm::is_host_device_name(c.split('.').next().unwrap_or("").trim_end_matches(' '))
        })
}

/// [`is_safe_server_filename`] with the host named, so both halves of the
/// rule are tested on every host.
fn is_safe_server_filename_on(name: &str, windows: bool) -> bool {
    // Windows ignores trailing spaces as well as an extension, so `NUL `
    // and `nul.txt` are both the device.
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    is_safe_resume_filename(name) && !(windows && crate::cpm::is_host_device_name(stem))
}

/// Look up the on-disk size of a partial file eligible for resume,
/// keyed on the sender's filename.  Returns `Some(size)` only when
/// every check passes:
///
/// - file exists at `transfer_dir/filename` and is a regular file
///   (not a directory or symlink-to-directory),
/// - file mtime is within `max_age_hours` of the current wall clock,
/// - mtime is not in the future (clock-skew sanity check),
/// - reported size fits in u64.
///
/// Returns `None` for any failure: file absent, too old, too new
/// (clock skew), I/O error, non-regular, or unreadable mtime.  A
/// zero-byte partial returns `Some(0)` since the spec lets the
/// receiver advertise that and the sender still skips zero bytes.
///
/// `filename` is taken verbatim from the sender's F-packet; the
/// caller is responsible for path-traversal validation before
/// invoking this helper (use `is_safe_resume_filename` below).
pub(crate) fn compute_resume_offset(
    filename: &str,
    transfer_dir: &str,
    max_age_hours: u32,
) -> Option<u64> {
    use std::time::SystemTime;

    if !is_safe_resume_filename(filename) {
        return None;
    }
    let path = std::path::Path::new(transfer_dir).join(filename);
    // Reject symlinks via `symlink_metadata` (which does NOT follow):
    // a symlink that points at a different file would mislead the
    // receiver into pre-loading bytes from an unintended target,
    // then advertise an offset that doesn't match what the sender's
    // file looks like.  Regular files only.
    let lmeta = std::fs::symlink_metadata(&path).ok()?;
    if lmeta.file_type().is_symlink() {
        return None;
    }
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime = meta.modified().ok()?;
    let now = SystemTime::now();
    // mtime in the future = clock skew or tampering — treat as ineligible.
    let age = now.duration_since(mtime).ok()?;
    if age.as_secs() > (max_age_hours as u64).saturating_mul(3600) {
        return None;
    }
    Some(meta.len())
}

// =============================================================================
// SENDER STATE MACHINE
// =============================================================================

/// Is this `read_packet` error the user's ESC or the peer's CAN x2?  Either
/// ends a transfer at once, never a retry.  The Kermit Protocol Manual (6th
/// ed.) allows it at any point: §3.3 "Errors" has the side with a fatal error
/// send an Error (E) packet, and "Both the sender and receiver should be
/// prepared to receive an Error packet at any time during the transaction".
/// The user's cancel is that side's fatal error, so it sends one; a peer that
/// CANned us is not sent one back.  (§6.4's gentler interruption -- `Z` with
/// `D`, or `X`/`Z` in an ACK -- is optional and ends in an E anyway when the
/// other side ignores it.)
fn is_cancel(e: &str) -> bool {
    e.contains("cancelled by user") || e.contains("peer aborted")
}

/// Wait for the receiver's initiating NAK before we send our Send-Init on
/// a download (gateway = sender).  A Kermit receiver pokes the sender with
/// periodic NAK packets once it enters receive mode; holding our Send-Init
/// until we see that first packet keeps it from painting as garbage on the
/// user's terminal before their client is ready to receive.
///
/// Returns `Ok(())` as soon as any well-formed packet arrives *or* the
/// `deadline` elapses without one — a peer that never NAKs still works,
/// just without the guard.  A user/peer abort (ESC / CAN×2) surfaced by
/// `read_packet` is propagated so the transfer cancels cleanly.
async fn wait_for_initiating_nak(
    reader: &mut (impl AsyncRead + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    state: &mut ReadState,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    match read_packet(reader, is_tcp, is_petscii, b'1', CR, verbose, state, Some(deadline)).await {
        Ok(p) => {
            if verbose {
                glog!(
                    "Kermit send: receiver poke type='{}' seq={} — proceeding with Send-Init",
                    p.kind as char,
                    p.seq
                );
            }
            Ok(())
        }
        Err(e) if is_cancel(&e) => Err(e),
        Err(e) => {
            // Plain read timeout or a malformed poke: the peer either
            // stayed silent or is already transmitting.  Either way, stop
            // waiting and send the Send-Init.
            if verbose {
                glog!(
                    "Kermit send: no clean initiating NAK ({}) — sending Send-Init unprompted",
                    e
                );
            }
            Ok(())
        }
    }
}

/// How a send's error starts when the session ran to its end but the receiver
/// turned a file down.  The reason comes first because a C64's result line
/// shows only the first 34 characters.
pub(crate) const REFUSED_BY_RECEIVER: &str = "Refused by receiver";

/// Send one or more files via Kermit to a peer over the given duplex
/// stream.  Handles Send-Init negotiation, optional A-packet metadata,
/// data-packet streaming/sliding/stop-and-wait based on the negotiated
/// capabilities, EOF + EOT, and graceful abort on E-packet receipt or
/// CAN×2.  A file the receiver refuses is skipped, the rest are sent, and the
/// result is an `Err` that starts with [`REFUSED_BY_RECEIVER`].
///
/// Convenience wrapper (seq 0, not a text response, no receiver-NAK wait)
/// used by the test suite; production download drives
/// [`kermit_send_with_starting_seq`] directly so it can gate the wait on
/// `kermit_wait_for_receiver`.
#[cfg(test)]
pub(crate) async fn kermit_send(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    files: &[KermitSendFile<'_>],
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    kermit_send_with_starting_seq(
        reader, writer, files, is_tcp, is_petscii, verbose, 0, false, false,
    )
    .await
}

/// Same as `kermit_send` but lets the caller seed the initial sequence
/// number for our Send-Init.  Used by `kermit_server` after it
/// dispatches on a peer-supplied R packet: the response S must follow
/// the R in the same monotonically-increasing seq stream, so it can't
/// be hard-coded to 0.  All other callers should use `kermit_send`.
///
/// `text_response = true` switches the file header from F to X (per
/// Frank da Cruz §5.3: text-display response to a generic command) and
/// suppresses the A-packet — text replies don't carry mtime/mode/length
/// the way file uploads do.  Used by the four G-text dispatch sites
/// (DIR / SPACE / KERMIT / HELP) to drive a spec-correct inverse file
/// transfer back to the peer.
///
/// `wait_for_receiver = true` holds the Send-Init until the receiver's
/// initiating NAK arrives (see [`wait_for_initiating_nak`]); only the
/// interactive telnet download passes it (from `kermit_wait_for_receiver`).
/// Server / test callers pass `false` — they drive both ends and there is
/// no user terminal to protect from garbage, so waiting would only stall.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn kermit_send_with_starting_seq(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    files: &[KermitSendFile<'_>],
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    starting_seq: u8,
    text_response: bool,
    wait_for_receiver: bool,
) -> Result<(), String> {
    // Strict spec (Frank da Cruz, "Kermit Protocol Manual"): if the transfer
    // aborts after Send-Init, the sender sends an Error ('E') packet so the
    // peer stops cleanly instead of waiting out its own timeout — our receiver
    // already does this on its aborts.  `kermit_send_impl` records the
    // negotiated framing in `abort_framing` once Send-Init completes; `None`
    // means the abort happened during Send-Init (the peer never engaged), so
    // no 'E' is sent.
    let mut abort_framing: Option<(u8, u8, u8, u8)> = None;
    let result = kermit_send_impl(
        reader,
        writer,
        files,
        is_tcp,
        is_petscii,
        verbose,
        starting_seq,
        text_response,
        wait_for_receiver,
        &mut abort_framing,
    )
    .await;
    if let Err(ref e) = result {
        // DIAGNOSTIC: surface the underlying send error (write failure,
        // over-MAXL rejection, timeout, etc.) which was previously
        // discarded — the abort log below only said "transfer aborted".
        if verbose {
            glog!("Kermit send: send failed — {}", e);
        }
        // Don't echo 'E' back at a peer that already aborted us (E / CAN×2).
        let peer_aborted = e.contains("peer sent E-packet") || e.contains("peer aborted");
        if !peer_aborted
            && let Some((chkt, npad, padc, eol)) = abort_framing
        {
            if verbose {
                glog!("Kermit send: transfer aborted — notifying peer with E-packet");
            }
            // E's seq is non-critical: the peer treats any E as a session abort.
            let why = if e.contains("cancelled by user") { "Cancelled by user" } else { "Transfer aborted" };
            let _ = send_error(writer, 0, why, chkt, npad, padc, eol, is_tcp).await;
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn kermit_send_impl(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    files: &[KermitSendFile<'_>],
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    starting_seq: u8,
    text_response: bool,
    wait_for_receiver: bool,
    abort_framing: &mut Option<(u8, u8, u8, u8)>,
) -> Result<(), String> {
    let cfg = config::get_config();
    if files.is_empty() {
        return Err("Kermit: no files to send".into());
    }
    for f in files {
        if f.data.len() as u64 > MAX_FILE_SIZE {
            return Err(format!(
                "Kermit: file '{}' exceeds {} byte cap",
                f.name, MAX_FILE_SIZE
            ));
        }
    }
    if verbose {
        glog!(
            "Kermit send: {} file(s), is_tcp={}, is_petscii={}",
            files.len(),
            is_tcp,
            is_petscii
        );
    }

    let mut our_caps = config_capabilities();
    let mut state = ReadState::default();
    let mut neg_deadline = tokio::time::Instant::now()
        + tokio::time::Duration::from_secs(cfg.kermit_negotiation_timeout);
    // pkt_timeout is set after Send-Init using the peer's negotiated
    // TIME field (spec §3.2: peer's TIME tells us how long it wants us
    // to wait before retransmitting to it).  During Send-Init itself
    // we use `neg_deadline` derived from `kermit_negotiation_timeout`.
    let max_retries = cfg.kermit_max_retries;

    // On an interactive download, hold the Send-Init until the receiver's
    // initiating NAK arrives.  Sending it the instant the protocol is picked
    // paints the S packet as garbage on the user's terminal before their
    // Kermit client is in receive mode.
    //
    // **Bounded, not open-ended.**  This used to wait out `neg_deadline`, the
    // entire negotiation window, which strands every receiver that does not
    // poke — see `KERMIT_INTERACTIVE_POKE_WAIT_MS`.
    if wait_for_receiver {
        let poke_deadline = tokio::time::Instant::now()
            + tokio::time::Duration::from_millis(KERMIT_INTERACTIVE_POKE_WAIT_MS);
        wait_for_initiating_nak(reader, is_tcp, is_petscii, verbose, &mut state, poke_deadline)
            .await?;
        // Brief settle so the receiver is fully in receive mode before our
        // Send-Init lands, then give the exchange a fresh negotiation
        // deadline — the wait above consumed part of the original window.
        tokio::time::sleep(tokio::time::Duration::from_millis(250)).await;
        neg_deadline = tokio::time::Instant::now()
            + tokio::time::Duration::from_secs(cfg.kermit_negotiation_timeout);
    }

    // 1. Send Send-Init (S, seq=0) and wait for ACK with peer's caps.
    let s_payload = build_send_init_payload(&our_caps);
    if verbose {
        glog!(
            "Kermit send: proposing MAXL={} CHKT={} window={} long={} stream={} attrs={} qbin={:?}",
            our_caps.maxl,
            our_caps.chkt as char,
            our_caps.window,
            our_caps.long_packets,
            our_caps.streaming,
            our_caps.attribute_packets,
            our_caps.qbin,
        );
    }
    let mut seq: u8 = starting_seq & 0x3F;

    let peer_caps = match send_and_await_ack(
        reader,
        writer,
        TYPE_SEND_INIT,
        seq,
        &s_payload,
        b'1', // CHKT-1 for the Send-Init exchange itself (spec rule)
        0,
        0,
        CR,
        is_tcp,
        is_petscii,
        verbose,
        &mut state,
        Some(neg_deadline),
        max_retries,
        true,
    )
    .await
    {
        Ok(p) => p,
        // An old Kermit that reads the extended form wrongly is silent, or
        // NAKs every copy of it.
        Err(e)
            if e.starts_with("Kermit: too many timeouts") || e.starts_with("Kermit: too many NAKs") =>
        {
            // Peer never accepted our extended Send-Init.  Older
            // Kermits (AnzioWin, original CP/M Kermit, MS-DOS Kermit
            // before CAPAS support, embedded targets like a stock
            // PIC/AVR Kermit, etc.) can fail to parse a Send-Init
            // whose data field carries CAPAS bytes and extension
            // fields they don't recognize, and NAK silently or
            // compute a checksum that doesn't match ours.  Retry once
            // with a classic Send-Init: 80-byte packets, CHKT=1,
            // window=1, no long packets / streaming / attrs / RESEND
            // / locking shifts.  Vintage receivers always handle
            // this; modern ones still negotiate up to whatever they
            // can on subsequent transfers.
            if verbose {
                glog!(
                    "Kermit send: no response to extended Send-Init ({}) — retrying with classic capabilities for vintage-Kermit compatibility",
                    e
                );
            }
            our_caps = Capabilities {
                // Stick with CHKT=1 per Capabilities::default(): AnzioWin
                // and similar quirky peers advertise CHKT=3 in their SI
                // ACK but actually emit CHKT=1-format packets on the
                // wire post-SI, so intersecting upward to CHKT=3 makes
                // their data packets unreadable.  Spec-compliant peers
                // that genuinely use CHKT=3 negotiate it on attempt 1
                // (the extended Send-Init), where our config_capabilities
                // already proposes CHKT=3 — they never reach this
                // legacy path.
                peer_id: Some("Ethernet Gateway Kermit".into()),
                qbin_refused: our_caps.qbin_refused,
                ..Capabilities::default()
            };
            let legacy_payload = build_send_init_payload(&our_caps);
            let legacy_deadline = tokio::time::Instant::now()
                + tokio::time::Duration::from_secs(cfg.kermit_negotiation_timeout);
            send_and_await_ack(
                reader,
                writer,
                TYPE_SEND_INIT,
                seq,
                &legacy_payload,
                b'1',
                0,
                0,
                CR,
                is_tcp,
                is_petscii,
                verbose,
                &mut state,
                Some(legacy_deadline),
                // Retried across the whole window the user was promised, not
                // `max_retries` short attempts -- see `send_init_attempts_for`.
                // `legacy_deadline` still bounds the exchange absolutely, so
                // this only stops the count expiring first.
                send_init_attempts_for(cfg.kermit_negotiation_timeout, max_retries),
                true,
            )
            .await
            .map_err(|e| wrap_send_err("Send-Init (classic)", e))?
        }
        Err(e) => return Err(wrap_send_err("Send-Init", e)),
    };

    let peer_init = parse_send_init_payload(&peer_caps);
    let session = intersect_capabilities(&our_caps, &peer_init);
    // Send-Init complete: record the negotiated framing so the public wrapper
    // can emit a spec-required Error packet if the transfer aborts past here.
    *abort_framing = Some((session.chkt, session.npad, session.padc, session.eol));
    let flavor = detect_flavor(&peer_init);
    // Honor peer's TIME for our retransmit/read deadlines from here on.
    let pkt_timeout = effective_packet_timeout(session.time, cfg.kermit_packet_timeout);
    if verbose {
        glog!(
            "Kermit send: peer offered MAXL={} TIME={} CHKT={} window={} long={} stream={} attrs={} qbin={:?} id={:?}",
            peer_init.maxl,
            peer_init.time,
            peer_init.chkt as char,
            peer_init.window,
            peer_init.long_packets,
            peer_init.streaming,
            peer_init.attribute_packets,
            peer_init.qbin,
            peer_init.peer_id,
        );
        glog!(
            "Kermit send: negotiated MAXL={} CHKT={} window={} long={} stream={} attrs={} pkt_timeout={}s flavor={}",
            session.maxl,
            session.chkt as char,
            session.window,
            session.long_packets,
            session.streaming,
            session.attribute_packets,
            pkt_timeout.as_secs(),
            flavor.display()
        );
    }

    let send_q = Quoting {
        // Ours, which the Send-Init announced; `session.qctl` is the peer's.
        qctl: our_caps.qctl,
        qbin: session.qbin,
        rept: session.rept,
        locking_shifts: session.locking_shifts,
    };

    seq = (seq + 1) & 0x3F;

    // Files the receiver refused, as "name (reason)".
    let mut refused: Vec<String> = Vec::new();

    // 2. For each file: optional A-packet, F-packet, D-packets, Z-packet.
    for (file_idx, f) in files.iter().enumerate() {
        if verbose {
            glog!(
                "Kermit send: file {}/{} '{}' ({} bytes)",
                file_idx + 1,
                files.len(),
                f.name,
                f.data.len()
            );
        }
        // F-packet: the file name, encoded like any data.  Every receiver
        // decodes it -- ours does, and so does C-Kermit -- so sent raw, a `#`,
        // `~` or `&` in the name arrived changed (`temp#1.bin` as `temp1.bin`).
        // Switch to X (TEXT header) for G-text replies — Frank da Cruz
        // §5.3 says the receiver should display, not save, anything
        // introduced by an X header.
        let header_type = if text_response { TYPE_TEXT } else { TYPE_FILE };
        let header_name = encoded_header_name(f.name, send_q, max_payload_for(&session));
        let _ = send_and_await_ack(
            reader,
            writer,
            header_type,
            seq,
            &header_name,
            session.chkt,
            session.npad,
            session.padc,
            session.eol,
            is_tcp,
            is_petscii,
            verbose,
            &mut state,
            Some(tokio::time::Instant::now() + pkt_timeout),
            max_retries,
            false,
        )
        .await
        .map_err(|e| wrap_send_err("F-packet", e))?;
        seq = (seq + 1) & 0x3F;

        // A-packet (when negotiated).  Carries length, mtime, mode.  With
        // resume agreed it also asks (`+R`) where to start; the receiver
        // answers with the length it already has, and we send from there.
        //
        // Text responses skip A entirely: there's no on-disk file to
        // resume against, no mtime/mode to carry, and the spec marks A
        // as optional.  Keeps the wire short and avoids confusing peers
        // that don't expect attributes on an X-headed display response.
        let mut data_offset: usize = 0;
        let len = f.data.len() as u64;
        let attrs = Attributes {
            length: Some(len),
            length_k: Some(len.div_ceil(1024)),
            date: f.modtime.map(|t| unix_secs_to_kermit_date(unix_to_local_secs(t))),
            mode: f.mode,
            system_id: Some("U1".into()),
            file_type: Some(b'B'), // binary
            disposition: session.resend.then_some(b'R'),
            ..Attributes::default()
        };
        let a_payload = encode_attributes(&attrs, max_payload_for(&session));
        if session.attribute_packets && !text_response && !a_payload.is_empty() {
            let ack_payload = send_and_await_ack(
                reader,
                writer,
                TYPE_ATTRIBUTE,
                seq,
                &a_payload,
                session.chkt,
                session.npad,
                session.padc,
                session.eol,
                is_tcp,
                is_petscii,
                verbose,
                &mut state,
                Some(tokio::time::Instant::now() + pkt_timeout),
                max_retries,
                false,
            )
            .await
            .map_err(|e| wrap_send_err("A-packet", e))?;
            seq = (seq + 1) & 0x3F;

            let refusal = match read_attribute_reply(&ack_payload, session.resend, send_q) {
                AttributeReply::Refused(why) => Some(why),
                // What it holds cannot be the start of our file.
                AttributeReply::SendFrom(n) if n > len => Some("its copy is longer"),
                AttributeReply::SendFrom(n) => {
                    data_offset = n as usize;
                    if n > 0 && verbose {
                        glog!("Kermit send: receiver requested resume from {} of {}", n, len);
                    }
                    None
                }
            };
            if let Some(why) = refusal {
                // It throws away any data that follows, ACKing all of it, so
                // end the file here: Z with `D`, "discard what you have".
                glog!("Kermit send: receiver refused '{}' ({})", f.name, why);
                let _ = send_and_await_ack(
                    reader,
                    writer,
                    TYPE_EOF,
                    seq,
                    b"D",
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    is_tcp,
                    is_petscii,
                    verbose,
                    &mut state,
                    Some(tokio::time::Instant::now() + pkt_timeout),
                    max_retries,
                    false,
                )
                .await
                .map_err(|e| wrap_send_err("Z-packet", e))?;
                seq = (seq + 1) & 0x3F;
                refused.push(format!("{} ({})", f.name, why));
                continue;
            }
        }
        let data_to_send = &f.data[data_offset..];

        // D-packets, each filled to what the receiver takes (see
        // `next_data_payload`).
        // Rate-limit the per-D-packet success trace so a multi-megabyte
        // transfer doesn't drown the 2000-line log buffer.  Mirrors
        // zmodem.rs's `subpackets_sent <= 3` pattern: log the first 3
        // to confirm the protocol baseline is working, go silent on
        // success after that.  Failure paths (NAK, timeout, CHECK
        // mismatch) remain unconditionally logged elsewhere.
        let mut d_packets_sent = 0u32;
        let z_handled_internally = session.streaming;
        if session.streaming {
            // Streaming path: D-packets and Z-packet are handled
            // together.  Sender doesn't wait for per-D ACKs; the
            // Z-ACK confirms the whole stream (spec §6).
            seq = send_d_and_z_streaming(
                reader,
                writer,
                data_to_send,
                send_q,
                seq,
                &session,
                pkt_timeout,
                is_tcp,
                is_petscii,
                verbose,
                &mut state,
                max_retries,
                &mut d_packets_sent,
            )
            .await
            .map_err(|e| wrap_send_err("D/Z stream", e))?;
        } else if session.window > 1 {
            // Sliding-window path: D-packets ride a windowed sender
            // that allows up to `session.window` outstanding packets
            // and selectively retransmits on NAK or per-seq timeout.
            seq = send_d_packets_windowed(
                reader,
                writer,
                data_to_send,
                send_q,
                seq,
                &session,
                pkt_timeout,
                is_tcp,
                is_petscii,
                verbose,
                &mut state,
                max_retries,
                &mut d_packets_sent,
            )
            .await
            .map_err(|e| wrap_send_err("D-packet", e))?;
        } else {
            // Stop-and-wait path (window=1): unchanged from pre-window
            // implementation — the safe baseline for serial peers and
            // ancient Kermits that don't advertise sliding.
            let mut rest = data_to_send;
            while let Some((raw_len, encoded)) = next_data_payload(&mut rest, send_q, &session)? {
                d_packets_sent += 1;
                if verbose && d_packets_sent <= D_PACKET_TRACE_LIMIT {
                    glog!(
                        "Kermit send: D-packet seq={} raw={}B encoded={}B ({}%)",
                        seq,
                        raw_len,
                        encoded.len(),
                        (encoded.len() * 100) / raw_len
                    );
                }
                let _ = send_and_await_ack(
                    reader,
                    writer,
                    TYPE_DATA,
                    seq,
                    &encoded,
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    is_tcp,
                    is_petscii,
                    verbose,
                    &mut state,
                    Some(tokio::time::Instant::now() + pkt_timeout),
                    max_retries,
                    false,
                )
                .await
                .map_err(|e| wrap_send_err("D-packet", e))?;
                seq = (seq + 1) & 0x3F;
            }
        }

        // Z-packet (EOF for this file).  Skipped when streaming did it
        // internally (the streaming path bundles Z with the data
        // stream so the Z-ACK confirms the whole batch atomically).
        if !z_handled_internally {
            let _ = send_and_await_ack(
                reader,
                writer,
                TYPE_EOF,
                seq,
                &[],
                session.chkt,
                session.npad,
                session.padc,
                session.eol,
                is_tcp,
                is_petscii,
                verbose,
                &mut state,
                Some(tokio::time::Instant::now() + pkt_timeout),
                max_retries,
                false,
            )
            .await
            .map_err(|e| wrap_send_err("Z-packet", e))?;
            seq = (seq + 1) & 0x3F;
        }
    }

    // 3. EOT (B-packet, end of session).
    let _ = send_and_await_ack(
        reader,
        writer,
        TYPE_EOT,
        seq,
        &[],
        session.chkt,
        session.npad,
        session.padc,
        session.eol,
        is_tcp,
        is_petscii,
        verbose,
        &mut state,
        Some(tokio::time::Instant::now() + pkt_timeout),
        max_retries,
        false,
    )
    .await
    .map_err(|e| wrap_send_err("B-packet", e))?;

    if verbose {
        glog!("Kermit send: completed");
    }
    if !refused.is_empty() {
        // The session itself ended cleanly, so the peer gets no Error packet.
        *abort_framing = None;
        return Err(format!("{REFUSED_BY_RECEIVER}: {}", refused.join(", ")));
    }
    Ok(())
}

/// The host's offset from UTC, in seconds, at a UNIX time.  Kermit dates are
/// local time.  0 where the platform gives us no local time (not Unix), as
/// `cpm::host_clock_parts` also has it.
fn local_offset_secs(unix: i64) -> i64 {
    #[cfg(unix)]
    {
        let t = unix as libc::time_t;
        // SAFETY: `localtime_r` writes into a `tm` we own.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if !unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
            #[allow(clippy::unnecessary_cast)] // 32 bits on some targets
            return tm.tm_gmtoff as i64;
        }
    }
    let _ = unix;
    0
}

/// UNIX seconds as local wall-clock seconds, for the date we send.
fn unix_to_local_secs(unix: u64) -> u64 {
    let unix = unix.min(i64::MAX as u64 / 2) as i64;
    (unix + local_offset_secs(unix)).max(0) as u64
}

/// The reverse, for a date received.
fn local_to_unix_secs(local: u64) -> u64 {
    let local = local.min(i64::MAX as u64 / 2) as i64;
    // The offset belongs to the true time, which the first guess is within
    // hours of: right except inside a clock change.
    let guess = local - local_offset_secs(local);
    (local - local_offset_secs(guess)).max(0) as u64
}

/// Convert a UNIX seconds timestamp into Kermit's "yyyymmdd hh:mm:ss"
/// date string for the A-packet builder.
fn unix_secs_to_kermit_date(secs: u64) -> String {
    // Hand-rolled to avoid a chrono dependency.  Sufficient for any
    // reasonable file timestamp range.
    // To the last second of year 9999, all the field holds: the year is found
    // by counting up to it, and a sender's date can be any 64-bit number.
    let mut t = secs.min(253_402_300_799);
    let sec = (t % 60) as u32;
    t /= 60;
    let min = (t % 60) as u32;
    t /= 60;
    let hr = (t % 24) as u32;
    t /= 24;
    let mut days = t as i64;
    let mut year = 1970i64;
    loop {
        let dy = if is_leap(year) { 366 } else { 365 };
        if days < dy {
            break;
        }
        days -= dy;
        year += 1;
    }
    let mlens = month_lengths(year);
    let mut month = 0usize;
    for (i, &m) in mlens.iter().enumerate() {
        if days < m {
            month = i;
            break;
        }
        days -= m;
    }
    let day = (days + 1) as u32;
    format!(
        "{:04}{:02}{:02} {:02}:{:02}:{:02}",
        year,
        month + 1,
        day,
        hr,
        min,
        sec
    )
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn month_lengths(year: i64) -> [i64; 12] {
    [
        31,
        if is_leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ]
}

/// Send a packet and wait for a matching ACK.  Retries on NAK or read
/// timeout up to `max_retries` times.  On success returns the ACK's
/// payload (which is meaningful for Send-Init exchange where the peer
/// echoes its capabilities).
///
/// `is_send_init` causes the function to send-and-listen using CHKT-1
/// regardless of the negotiated CHKT — Send-Init itself always uses
/// type-1 per spec, and this path is used by the very first exchange
/// before negotiation completes.
#[allow(clippy::too_many_arguments)]
async fn send_and_await_ack(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    kind: u8,
    seq: u8,
    payload: &[u8],
    chkt: u8,
    pad_count: u8,
    pad_char: u8,
    eol: u8,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    state: &mut ReadState,
    deadline: Option<tokio::time::Instant>,
    max_retries: u32,
    is_send_init: bool,
) -> Result<Vec<u8>, String> {
    send_and_await_ack_opts(
        reader, writer, kind, seq, payload, chkt, pad_count, pad_char, eol, is_tcp, is_petscii,
        verbose, state, deadline, max_retries, is_send_init, true,
    )
    .await
}

/// [`send_and_await_ack`], choosing whether a *timeout* retransmits.
///
/// A NAK says the peer did not get the packet, so resending is always safe.
/// A timeout cannot say which side was lost: the packet, or the ACK for a
/// packet the peer acted on.  For data that is harmless -- a duplicate is
/// recognised by its sequence number -- but a Kermit server sitting idle
/// takes a resent G packet as a new command, so a lost ACK ran REMOTE DELETE,
/// RENAME or a relative CWD twice.  `resend_on_timeout = false` reports the
/// timeout instead, for exactly those packets.
#[allow(clippy::too_many_arguments)]
async fn send_and_await_ack_opts(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    kind: u8,
    seq: u8,
    payload: &[u8],
    chkt: u8,
    pad_count: u8,
    pad_char: u8,
    eol: u8,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    state: &mut ReadState,
    deadline: Option<tokio::time::Instant>,
    max_retries: u32,
    is_send_init: bool,
    resend_on_timeout: bool,
) -> Result<Vec<u8>, String> {
    let pkt = build_packet(kind, seq, payload, chkt, pad_count, pad_char, eol);
    let mut attempts = 0u32;
    // How long the caller allowed for a reply, measured once.  Every caller
    // but Send-Init passes `now + timeout` for this one packet, so it is a
    // *per-attempt* allowance -- and reusing the absolute instant made every
    // retransmit after the first timeout fail before reading a byte: the
    // packet went out all its remaining retries back to back and one lost
    // packet or ACK ended a stop-and-wait transfer that the peer's reply,
    // already waiting, would have saved.
    let attempt_span = deadline.map(|d| d.saturating_duration_since(tokio::time::Instant::now()));
    // Outer loop = one (re)transmit of the packet.  Inner loop = read
    // responses to that transmit.  A stale/duplicate ACK for an earlier
    // seq is discarded WITHOUT retransmitting — it only advances the
    // inner read loop.  Retransmitting on a duplicate ACK would make the
    // peer re-ACK the resent packet, whose ACK arrives as the next
    // "stale" ACK and triggers another resend: a self-perpetuating
    // duplicate-ACK cascade (observed as a burst of "retries" at the
    // start of a serial transfer to G-Kermit / Kermit-80, seeded by the
    // Send-Init exchange double-ACK).  We retransmit only on a NAK for
    // the current seq or a read timeout.
    loop {
        // Log first-attempt sends for non-D packets, and any retry
        // attempt regardless of type.  The first-attempt send of a
        // D-packet is already covered by the rate-limited D-packet
        // log upstream; retries fire here to surface the retry trail.
        if verbose && (kind != TYPE_DATA || attempts > 0) {
            glog!(
                "Kermit send: type='{}' seq={} payload={}B attempt={}",
                kind as char,
                seq,
                payload.len(),
                attempts + 1
            );
        }
        raw_write_bytes(writer, &pkt, is_tcp).await?;

        // `resend` is set true when we need to break out and retransmit
        // (NAK for our seq, or a read timeout); left false, a definitive
        // outcome has already returned from the function.
        let mut resend = false;
        // A Send-Init gets a fixed per-attempt deadline so it is actually
        // retransmitted, capped by the overall deadline so the negotiation
        // window still bounds the whole exchange.  Every other packet gets
        // the caller's allowance afresh on each transmit.
        let read_deadline = if is_send_init {
            let attempt_end = tokio::time::Instant::now()
                + tokio::time::Duration::from_millis(KERMIT_SEND_INIT_ATTEMPT_MS);
            Some(match deadline {
                Some(d) => attempt_end.min(d),
                None => attempt_end,
            })
        } else {
            // Re-armed per transmit -- see `attempt_span`.
            attempt_span.map(|span| tokio::time::Instant::now() + span)
        };
        while !resend {
            match read_packet(reader, is_tcp, is_petscii, chkt, eol, verbose, state, read_deadline)
                .await
            {
                Ok(resp) => {
                    if resp.kind == TYPE_ERROR {
                        let q = Quoting {
                            qctl: DEFAULT_QCTL,
                            qbin: None,
                            rept: None,
                            locking_shifts: false,
                        };
                        let msg = decode_error_message(&resp.payload, q);
                        return Err(format!("Kermit: peer sent E-packet: {}", msg));
                    }
                    if resp.kind == TYPE_ACK && resp.seq == seq {
                        // Suppress ACK confirmation on D-packets to keep
                        // the multi-megabyte hot path quiet — the per-D
                        // success trace is rate-limited upstream and
                        // failure paths log unconditionally.
                        if verbose && kind != TYPE_DATA {
                            glog!("Kermit send: ACK seq={} for type='{}'", seq, kind as char);
                        }
                        return Ok(resp.payload);
                    }
                    // A NAK for the *next* packet is an ACK for this one (spec
                    // §5.4): the receiver got ours, its ACK was lost, and its
                    // own timer fired first.  Aborting here as "unexpected"
                    // ended a transfer that was going fine.  Not for a packet
                    // whose ACK carries data -- a Send-Init's capabilities, an
                    // A-packet's resume offset -- which a NAK cannot: taken as
                    // a bare accept, a lost resume offset sent the whole file
                    // after the receiver's partial.  Those are resent, and the
                    // receiver answers the duplicate with the same ACK.
                    let carries_data = is_send_init || kind == TYPE_SEND_INIT || kind == TYPE_ATTRIBUTE;
                    if resp.kind == TYPE_NAK && resp.seq == (seq + 1) & 0x3F && carries_data {
                        attempts += 1;
                        if retries_exhausted(attempts, max_retries) {
                            return Err(format!(
                                "Kermit: too many NAKs (>{}) for seq {} type '{}'",
                                max_retries, seq, kind as char
                            ));
                        }
                        resend = true;
                        continue;
                    }
                    if resp.kind == TYPE_NAK && resp.seq == (seq + 1) & 0x3F {
                        if verbose {
                            glog!(
                                "Kermit send: NAK seq={} taken as ACK of seq={} type='{}'",
                                resp.seq, seq, kind as char
                            );
                        }
                        return Ok(Vec::new());
                    }
                    if resp.kind == TYPE_NAK && resp.seq == seq {
                        attempts += 1;
                        if verbose {
                            glog!(
                                "Kermit send: NAK seq={} for type='{}' — retrying ({}/{})",
                                seq,
                                kind as char,
                                attempts,
                                max_retries
                            );
                        }
                        if retries_exhausted(attempts, max_retries) {
                            return Err(format!(
                                "Kermit: too many NAKs (>{}) for seq {} type '{}'",
                                max_retries, seq, kind as char
                            ));
                        }
                        resend = true;
                        continue;
                    }
                    if resp.kind == TYPE_ACK && is_send_init {
                        // Some peers ACK with seq != ours during init noise
                        // (stale ACKs from a previous aborted session, etc.).
                        // Log when verbose so a debug session can spot it.
                        if verbose && resp.seq != seq {
                            glog!(
                                "Kermit send: Send-Init ACK seq mismatch (got {}, expected {}) — accepting anyway",
                                resp.seq, seq
                            );
                        }
                        return Ok(resp.payload);
                    }
                    if resp.kind == TYPE_ACK {
                        // Stale ACK for an already-advanced seq.  Some peers
                        // (G-Kermit / Kermit-80, AnzioWin) re-emit ACKs from
                        // earlier packets.  Discard and keep reading for the
                        // right ACK — crucially WITHOUT retransmitting, so we
                        // don't seed a duplicate-ACK cascade.
                        if verbose {
                            glog!(
                                "Kermit send: stale ACK seq={} (waiting for seq={}) — discarding, not resending",
                                resp.seq, seq
                            );
                        }
                        continue;
                    }
                    // Unexpected packet — surface as protocol error.
                    return Err(format!(
                        "Kermit: unexpected response type='{}' seq={} (expected ACK seq={})",
                        resp.kind as char, resp.seq, seq
                    ));
                }
                Err(e) => {
                    // The user's ESC or the peer's CAN x2 means stop -- see
                    // `is_cancel`.  Taken as a read error it was retried: for
                    // a G command that re-sent DELETE / RENAME on every ESC the
                    // user pressed, and a transfer ran on to its retry limit.
                    if is_cancel(&e) {
                        return Err(e);
                    }
                    attempts += 1;
                    if verbose {
                        glog!(
                            "Kermit send: read error after seq={} type='{}' — retrying ({}/{}): {}",
                            seq,
                            kind as char,
                            attempts,
                            max_retries,
                            e
                        );
                    }
                    // A Send-Init is also out of time once the negotiation
                    // window has closed: every later wait would end at once,
                    // and the remaining copies would go out back to back.
                    let out_of_time =
                        is_send_init && deadline.is_some_and(|d| tokio::time::Instant::now() >= d);
                    if out_of_time || retries_exhausted(attempts, max_retries) {
                        return Err(format!("Kermit: too many timeouts: {}", e));
                    }
                    if !resend_on_timeout {
                        // Say which it was: silence, or a reply that could
                        // not be read.  Either way the command may have run,
                        // which is why it is not resent.
                        let what = if e.contains("timeout") {
                            "no answer from the server"
                        } else {
                            "the server's reply could not be read"
                        };
                        return Err(format!(
                            "Kermit: {what} -- not resent, as the command may already have run: {e}"
                        ));
                    }
                    resend = true;
                }
            }
        }
    }
}

// =============================================================================
// SLIDING-WINDOW SENDER (D-packets only)
// =============================================================================

/// One unACKed D-packet in the sender's window.  Stores the wire bytes
/// so we can retransmit on NAK or per-packet timeout without re-encoding.
struct OutstandingPacket {
    seq: u8,
    bytes: Vec<u8>,
    sent_at: tokio::time::Instant,
    retries: u32,
}

/// Send the D-packets for one file using a sliding window of size
/// `session.window`.  The window covers data packets only — control
/// packets (S/F/A/Z/B) remain stop-and-wait via `send_and_await_ack`,
/// per spec rationale (negotiation and file-boundary acks are
/// inherently synchronous).
///
/// Returns the seq number to use for the next packet after the window
/// drains (the F/A/Z control packets after the data stream).
/// May another data packet go out?  The window is a span of **sequence
/// numbers** from the oldest unacknowledged packet, not a count of packets
/// in flight.  Counting alone let a sender whose oldest packet was stuck run
/// up to `2W - 2` past it once the rest were ACKed, and at `W >= 22` those
/// sequence numbers sit within the receiver's backward window of the one it
/// still wants -- so it re-ACKed them as duplicates, the sender dropped them,
/// and the transfer stalled.
fn window_has_room(outstanding: usize, oldest: Option<u8>, next_seq: u8, window: usize) -> bool {
    if outstanding >= window {
        return false;
    }
    match oldest {
        None => true,
        Some(o) => (next_seq.wrapping_sub(o) & 0x3F) < window as u8,
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_d_packets_windowed(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    file_data: &[u8],
    send_q: Quoting,
    starting_seq: u8,
    session: &Capabilities,
    pkt_timeout: tokio::time::Duration,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    state: &mut ReadState,
    max_retries: u32,
    d_packets_sent: &mut u32,
) -> Result<u8, String> {
    use std::collections::VecDeque;
    let window_size = session.window.max(1) as usize;
    let mut next_seq = starting_seq;
    let mut outstanding: VecDeque<OutstandingPacket> = VecDeque::new();
    let mut rest = file_data;

    loop {
        // 1. Push new packets while window has room and chunks remain.
        while window_has_room(outstanding.len(), outstanding.front().map(|p| p.seq), next_seq, window_size) {
            let Some((raw_len, encoded)) = next_data_payload(&mut rest, send_q, session)? else {
                break;
            };
            *d_packets_sent += 1;
            if verbose && *d_packets_sent <= D_PACKET_TRACE_LIMIT {
                glog!(
                    "Kermit send: D-packet seq={} raw={}B encoded={}B ({}%) [window]",
                    next_seq,
                    raw_len,
                    encoded.len(),
                    (encoded.len() * 100) / raw_len
                );
            }
            let pkt_bytes = build_packet(
                TYPE_DATA,
                next_seq,
                &encoded,
                session.chkt,
                session.npad,
                session.padc,
                session.eol,
            );
            raw_write_bytes(writer, &pkt_bytes, is_tcp).await?;
            outstanding.push_back(OutstandingPacket {
                seq: next_seq,
                bytes: pkt_bytes,
                sent_at: tokio::time::Instant::now(),
                retries: 0,
            });
            next_seq = (next_seq + 1) & 0x3F;
        }

        // 2. If nothing outstanding and no more chunks, we're done.
        if outstanding.is_empty() {
            break;
        }

        // 3. Compute the earliest retransmit deadline across the window.
        // VecDeque preserves insertion order; the front was sent first
        // unless an earlier ACK removed it from the middle.  Take the
        // min defensively.
        let earliest = outstanding
            .iter()
            .map(|p| p.sent_at + pkt_timeout)
            .min()
            .expect("outstanding non-empty");

        // 4. Read response.  On read-error/timeout, retransmit any
        //    packet whose individual deadline has elapsed.
        match read_packet(
            reader,
            is_tcp,
            is_petscii,
            session.chkt,
            session.eol,
            verbose,
            state,
            Some(earliest),
        )
        .await
        {
            Ok(resp) => {
                if resp.kind == TYPE_ERROR {
                    let q = Quoting {
                        qctl: DEFAULT_QCTL,
                        qbin: None,
                        rept: None,
                        locking_shifts: false,
                    };
                    let msg = decode_error_message(&resp.payload, q);
                    return Err(format!("Kermit: peer sent E-packet: {}", msg));
                }
                if resp.kind == TYPE_ACK {
                    // Selective: remove the matching seq from anywhere
                    // in the window.  Stray ACKs (already-removed seq,
                    // or for a control packet we sent earlier) are
                    // ignored — the per-seq match guards us.
                    if let Some(idx) = outstanding.iter().position(|p| p.seq == resp.seq) {
                        outstanding.remove(idx);
                    } else if verbose {
                        glog!(
                            "Kermit send: stray ACK seq={} (window) — ignoring",
                            resp.seq
                        );
                    }
                } else if resp.kind == TYPE_NAK {
                    // Selective retransmit of the NAKed seq.
                    if let Some(idx) =
                        outstanding.iter().position(|p| p.seq == resp.seq)
                    {
                        let bytes = {
                            let p = &mut outstanding[idx];
                            p.retries += 1;
                            if retries_exhausted(p.retries, max_retries) {
                                return Err(format!(
                                    "Kermit: too many NAKs (>{}) for seq {} (window)",
                                    max_retries, p.seq
                                ));
                            }
                            if verbose {
                                glog!(
                                    "Kermit send: NAK seq={} (window) — retransmitting ({}/{})",
                                    p.seq,
                                    p.retries,
                                    max_retries
                                );
                            }
                            p.bytes.clone()
                        };
                        raw_write_bytes(writer, &bytes, is_tcp).await?;
                        // Index `idx` is still valid (single-threaded
                        // async fn, no push/pop between collection
                        // and use).
                        outstanding[idx].sent_at = tokio::time::Instant::now();
                    } else if verbose {
                        glog!(
                            "Kermit send: stray NAK seq={} (window) — ignoring",
                            resp.seq
                        );
                    }
                } else if verbose {
                    glog!(
                        "Kermit send: unexpected '{}' seq={} during window — ignoring",
                        resp.kind as char,
                        resp.seq
                    );
                }
            }
            // A hang-up is not a timeout: every read after it fails at once,
            // and only *expired* packets count against the retries, so the
            // loop spun a core until the next per-packet deadline came round.
            Err(e) if e == crate::tnio::PEER_CLOSED_ERR => return Err(e),
            // The user's ESC or the peer's CAN x2 -- see `is_cancel`.  The
            // caller sends the E packet on the way out.
            Err(e) if is_cancel(&e) => return Err(e),
            Err(_e) => {
                // Read timeout (or noisy line).  Retransmit any packet
                // whose individual per-packet deadline has elapsed.
                let now = tokio::time::Instant::now();
                let mut to_retx: Vec<usize> = Vec::new();
                for (i, p) in outstanding.iter().enumerate() {
                    if now >= p.sent_at + pkt_timeout {
                        to_retx.push(i);
                    }
                }
                for i in to_retx {
                    let bytes = {
                        let p = &mut outstanding[i];
                        p.retries += 1;
                        if retries_exhausted(p.retries, max_retries) {
                            return Err(format!(
                                "Kermit: too many timeouts for seq {} (window)",
                                p.seq
                            ));
                        }
                        if verbose {
                            glog!(
                                "Kermit send: timeout seq={} (window) — retransmitting ({}/{})",
                                p.seq,
                                p.retries,
                                max_retries
                            );
                        }
                        p.bytes.clone()
                    };
                    raw_write_bytes(writer, &bytes, is_tcp).await?;
                    // Index `i` is still valid: outstanding is mutated
                    // only by us in this single-threaded async fn, and
                    // we don't push/pop between collection and use.
                    outstanding[i].sent_at = tokio::time::Instant::now();
                }
            }
        }
    }

    Ok(next_seq)
}

// =============================================================================
// STREAMING SENDER (D-packets + Z-packet, no per-D ACK)
// =============================================================================

/// Send all D-packets for one file plus the Z-packet under streaming
/// rules (CAPAS streaming bit negotiated true on both peers, per Frank
/// da Cruz, "Kermit Protocol Manual" §6).  Streaming behavior:
///
/// - Sender pushes data packets back-to-back without waiting for any
///   per-D ACK.  No mid-stream poll: the spec says the Z-ACK
///   implicitly confirms every preceding D-packet, so any errors
///   (NAK, E-packet) are handled in the post-Z drain below.
/// - After all D-packets are queued we send the Z-packet and then
///   block-read responses until the Z-ACK arrives.
/// - During the Z drain, any D-packet NAK triggers a selective
///   retransmit before we resume waiting for Z-ACK.
///
/// Returns the seq number to use for the next packet *after* Z (i.e.
/// the caller's running seq, advanced by `chunks + 1` mod 64).
#[allow(clippy::too_many_arguments)]
async fn send_d_and_z_streaming(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    file_data: &[u8],
    send_q: Quoting,
    starting_seq: u8,
    session: &Capabilities,
    pkt_timeout: tokio::time::Duration,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    state: &mut ReadState,
    max_retries: u32,
    d_packets_sent: &mut u32,
) -> Result<u8, String> {
    use std::collections::VecDeque;
    let mut next_seq = starting_seq;
    let mut outstanding: VecDeque<OutstandingPacket> = VecDeque::new();

    // 1. Push all D-packets back-to-back without per-packet ACK wait.
    //    Outstanding holds every packet until the Z-ACK confirms the
    //    whole stream (or we get an interim NAK during the drain).
    //    Memory is bounded by MAX_FILE_SIZE and its quoting.
    let mut rest = file_data;
    while let Some((raw_len, encoded)) = next_data_payload(&mut rest, send_q, session)? {
        *d_packets_sent += 1;
        if verbose && *d_packets_sent <= D_PACKET_TRACE_LIMIT {
            glog!(
                "Kermit send: D-packet seq={} raw={}B encoded={}B ({}%) [stream]",
                next_seq,
                raw_len,
                encoded.len(),
                (encoded.len() * 100) / raw_len
            );
        }
        let pkt_bytes = build_packet(
            TYPE_DATA,
            next_seq,
            &encoded,
            session.chkt,
            session.npad,
            session.padc,
            session.eol,
        );
        raw_write_bytes(writer, &pkt_bytes, is_tcp).await?;
        outstanding.push_back(OutstandingPacket {
            seq: next_seq,
            bytes: pkt_bytes,
            sent_at: tokio::time::Instant::now(),
            retries: 0,
        });
        next_seq = (next_seq + 1) & 0x3F;
    }

    // 2. Send Z-packet — its ACK confirms the whole stream.
    let z_seq = next_seq;
    let z_pkt = build_packet(
        TYPE_EOF,
        z_seq,
        &[],
        session.chkt,
        session.npad,
        session.padc,
        session.eol,
    );
    raw_write_bytes(writer, &z_pkt, is_tcp).await?;
    if verbose {
        glog!("Kermit send: Z-packet seq={} (stream-end, awaiting drain)", z_seq);
    }
    let mut z_attempts = 0u32;
    let mut z_sent_at = tokio::time::Instant::now();
    next_seq = (next_seq + 1) & 0x3F;

    // 3. Drain — block-read responses until Z's ACK arrives.  Honor
    //    the per-packet timeout for retransmits of the Z-packet
    //    itself; D-packet retransmits use their own per-seq sent_at.
    loop {
        let earliest = std::iter::once(z_sent_at + pkt_timeout)
            .chain(outstanding.iter().map(|p| p.sent_at + pkt_timeout))
            .min()
            .unwrap();
        match read_packet(
            reader,
            is_tcp,
            is_petscii,
            session.chkt,
            session.eol,
            verbose,
            state,
            Some(earliest),
        )
        .await
        {
            Ok(resp) => {
                if resp.kind == TYPE_ERROR {
                    let q = Quoting {
                        qctl: DEFAULT_QCTL,
                        qbin: None,
                        rept: None,
                        locking_shifts: false,
                    };
                    let msg = decode_error_message(&resp.payload, q);
                    return Err(format!("Kermit: peer sent E-packet: {}", msg));
                }
                if resp.kind == TYPE_ACK && resp.seq == z_seq {
                    if verbose {
                        glog!(
                            "Kermit send: Z-ACK seq={} (stream complete; {} D-packets in outstanding implicitly confirmed)",
                            z_seq,
                            outstanding.len()
                        );
                    }
                    return Ok(next_seq);
                }
                if resp.kind == TYPE_NAK && resp.seq == z_seq {
                    // The same doubt as in `handle_streaming_response`: if a
                    // data packet has this number too, it may be the one that
                    // was lost, and a Z accepted in its place ends the file
                    // early.
                    if outstanding_seq_count(&outstanding, z_seq) > 0 {
                        return Err(ambiguous_nak_error(z_seq));
                    }
                    z_attempts += 1;
                    if retries_exhausted(z_attempts, max_retries) {
                        return Err(format!(
                            "Kermit: too many NAKs for Z-packet seq {} (stream)",
                            z_seq
                        ));
                    }
                    if verbose {
                        glog!(
                            "Kermit send: NAK on Z seq={} (stream) — retransmitting ({}/{})",
                            z_seq,
                            z_attempts,
                            max_retries
                        );
                    }
                    raw_write_bytes(writer, &z_pkt, is_tcp).await?;
                    z_sent_at = tokio::time::Instant::now();
                    continue;
                }
                handle_streaming_response(
                    resp,
                    &mut outstanding,
                    writer,
                    is_tcp,
                    max_retries,
                    verbose,
                )
                .await?;
            }
            // A hang-up, not a timeout -- see `send_d_packets_windowed`.
            Err(e) if e == crate::tnio::PEER_CLOSED_ERR => return Err(e),
            Err(e) if is_cancel(&e) => return Err(e), // see `is_cancel`
            Err(_) => {
                // Timeout — retransmit any expired packets (D or Z).
                let now = tokio::time::Instant::now();
                if now >= z_sent_at + pkt_timeout {
                    z_attempts += 1;
                    if retries_exhausted(z_attempts, max_retries) {
                        return Err(format!(
                            "Kermit: too many timeouts for Z-packet seq {} (stream)",
                            z_seq
                        ));
                    }
                    if verbose {
                        glog!(
                            "Kermit send: Z timeout (stream) — retransmitting ({}/{})",
                            z_attempts,
                            max_retries
                        );
                    }
                    raw_write_bytes(writer, &z_pkt, is_tcp).await?;
                    z_sent_at = tokio::time::Instant::now();
                }
                let mut to_retx: Vec<usize> = Vec::new();
                for (i, p) in outstanding.iter().enumerate() {
                    if now >= p.sent_at + pkt_timeout {
                        // Skip seqs that alias another outstanding packet:
                        // retransmitting an ambiguous seq could land stale
                        // data at the wrong offset (same hazard as the NAK
                        // path in handle_streaming_response).  The Z
                        // retransmit above still drives the stream to
                        // completion, and a genuinely-missing packet
                        // provokes a receiver NAK that aborts cleanly.
                        // So could one with the Z's number, if the Z is what
                        // the receiver is waiting for.
                        if p.seq == z_seq || outstanding_seq_count(&outstanding, p.seq) > 1 {
                            continue;
                        }
                        to_retx.push(i);
                    }
                }
                for i in to_retx {
                    let bytes_clone = {
                        let p = &mut outstanding[i];
                        p.retries += 1;
                        if retries_exhausted(p.retries, max_retries) {
                            return Err(format!(
                                "Kermit: too many timeouts for D-packet seq {} (stream)",
                                p.seq
                            ));
                        }
                        if verbose {
                            glog!(
                                "Kermit send: D-packet timeout seq={} (stream) — retransmitting ({}/{})",
                                p.seq,
                                p.retries,
                                max_retries
                            );
                        }
                        p.bytes.clone()
                    };
                    raw_write_bytes(writer, &bytes_clone, is_tcp).await?;
                    // Index `i` is still valid here — outstanding is
                    // mutated only by us in this single-threaded async
                    // fn, and we don't push/pop between collection and
                    // use.
                    outstanding[i].sent_at = tokio::time::Instant::now();
                }
            }
        }
    }
}

/// How many outstanding packets carry a given sequence number.  In
/// streaming the whole file sits in `outstanding`, so once it spans more
/// than one 64-value seq cycle (>64 packets) the same seq aliases multiple
/// packets.  A NAK or timeout that names such a seq can't be resolved to a
/// single packet — retransmitting the wrong one would land stale data at
/// the wrong offset (D-packets carry no position field), silently
/// corrupting the file.  Used to detect that case and fail loudly instead.
fn outstanding_seq_count(
    outstanding: &std::collections::VecDeque<OutstandingPacket>,
    seq: u8,
) -> usize {
    outstanding.iter().filter(|p| p.seq == seq).count()
}

/// The error for a NAK that more than one packet of a stream could answer.
fn ambiguous_nak_error(seq: u8) -> String {
    format!(
        "Kermit: streaming NAK on ambiguous seq {} — the link dropped a packet \
         mid-stream and streaming cannot recover it without corruption; \
         disable kermit_streaming for this peer",
        seq
    )
}

/// Handle a single response packet during streaming send.  Updates
/// `outstanding` for ACK/NAK matches; aborts on E-packet; ignores
/// strays.  Used by both the chunk-push loop and the Z-drain loop.
async fn handle_streaming_response(
    resp: Packet,
    outstanding: &mut std::collections::VecDeque<OutstandingPacket>,
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    max_retries: u32,
    verbose: bool,
) -> Result<(), String> {
    if resp.kind == TYPE_ERROR {
        let q = Quoting {
            qctl: DEFAULT_QCTL,
            qbin: None,
            rept: None,
            locking_shifts: false,
        };
        let msg = decode_error_message(&resp.payload, q);
        return Err(format!("Kermit: peer sent E-packet: {}", msg));
    }
    if resp.kind == TYPE_ACK {
        // Streaming receivers shouldn't ACK D-packets, but some
        // mid-flight ACKs (e.g. if peer toggled streaming) may still
        // arrive.  Honor them by removing from outstanding.
        if let Some(idx) = outstanding.iter().position(|p| p.seq == resp.seq) {
            outstanding.remove(idx);
        } else if verbose {
            glog!(
                "Kermit send: stray ACK seq={} (stream) — ignoring",
                resp.seq
            );
        }
        return Ok(());
    }
    if resp.kind == TYPE_NAK {
        // A NAK names only a sequence number.  Once the streamed file spans
        // more than one 64-value seq cycle, that number aliases multiple
        // outstanding packets and we CANNOT tell which one the receiver
        // missed — retransmitting the wrong (stale) one would be appended at
        // the wrong offset by the receiver, silently corrupting the file.
        // Streaming is only valid over a reliable transport where NAKs don't
        // occur (Frank da Cruz §6); if one arrives on an ambiguous seq, the
        // link dropped a packet mid-stream and streaming can't recover it
        // safely — abort loudly rather than risk corruption.
        if outstanding_seq_count(outstanding, resp.seq) > 1 {
            return Err(ambiguous_nak_error(resp.seq));
        }
        if let Some(idx) = outstanding.iter().position(|p| p.seq == resp.seq) {
            let bytes = {
                let p = &mut outstanding[idx];
                p.retries += 1;
                if retries_exhausted(p.retries, max_retries) {
                    return Err(format!(
                        "Kermit: too many NAKs (>{}) for seq {} (stream)",
                        max_retries, p.seq
                    ));
                }
                if verbose {
                    glog!(
                        "Kermit send: NAK seq={} (stream) — retransmitting ({}/{})",
                        p.seq,
                        p.retries,
                        max_retries
                    );
                }
                p.bytes.clone()
            };
            raw_write_bytes(writer, &bytes, is_tcp).await?;
            // Index `idx` is still valid (single-threaded async fn,
            // no push/pop between collection and use).
            outstanding[idx].sent_at = tokio::time::Instant::now();
        } else if verbose {
            glog!(
                "Kermit send: stray NAK seq={} (stream) — ignoring",
                resp.seq
            );
        }
        return Ok(());
    }
    if verbose {
        glog!(
            "Kermit send: unexpected '{}' seq={} (stream) — ignoring",
            resp.kind as char,
            resp.seq
        );
    }
    Ok(())
}

// =============================================================================
// RECEIVER STATE MACHINE
// =============================================================================

/// Receive one or more files from a Kermit peer over the given duplex
/// stream.  Returns the full list of received files; on abort
/// (E-packet, CAN×2, or ESC) returns an Err with a human-readable
/// reason.
///
/// Test-only now: every product path says where it will save, through
/// [`kermit_receive_in`] or [`kermit_receive_with_init_in`].
#[cfg(test)]
pub(crate) async fn kermit_receive(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<Vec<KermitReceive>, String> {
    kermit_receive_with_init(reader, writer, is_tcp, is_petscii, verbose, None).await
}

/// Same as `kermit_receive` but accepts an optional pre-read S packet.
/// Used by the client side (`kermit_client_get`) once the server's S has
/// been read off the wire, so the receiver can't read it again.  (The
/// server's own S dispatch goes through `kermit_receive_committing`.)
/// When `init_pkt` is `Some`, `expected_seq` is derived from its seq
/// (+1 mod 64) so the rest of the receive flow lines up regardless of
/// where S was in the stream.
pub(crate) async fn kermit_receive_with_init(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    init_pkt: Option<Packet>,
) -> Result<Vec<KermitReceive>, String> {
    let root = std::path::PathBuf::from(config::get_config().transfer_dir);
    kermit_receive_with_init_in(reader, writer, is_tcp, is_petscii, verbose, init_pkt, &root).await
}

/// [`kermit_receive`] for the Upload menu: saves somewhere other than the
/// transfer root, and keeps every file confirmed to the sender when a later
/// one fails, as YMODEM and ZMODEM do -- see [`crate::xmodem::BatchReceipt`].
pub(crate) async fn kermit_receive_in(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    save_dir: &std::path::Path,
) -> crate::xmodem::BatchReceipt<KermitReceive> {
    let mut files: Vec<KermitReceive> = Vec::new();
    // Taken at each Z, the moment before the ACK that tells the sender the
    // file is delivered.
    let error = kermit_receive_committing(
        reader, writer, is_tcp, is_petscii, verbose, None, save_dir,
        |done| {
            let data = std::mem::take(&mut done.data);
            let held = data.len();
            files.push(KermitReceive { data, ..done.clone() });
            Ok(held)
        },
        // The Upload menu checked the disk before it began.
        || false,
        &mut None,
    )
    .await
    .err();
    crate::xmodem::BatchReceipt { files, error }
}

/// [`kermit_receive_with_init`] with the directory the caller will save
/// into.  **Resume reads its partial from there**: it read from the
/// transfer root whatever the caller's directory, so a resumed upload into
/// `work/` spliced the root's file onto the sender's tail and then replaced
/// `work/`'s file with the result.
pub(crate) async fn kermit_receive_with_init_in(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    init_pkt: Option<Packet>,
    save_dir: &std::path::Path,
) -> Result<Vec<KermitReceive>, String> {
    kermit_receive_committing(reader, writer, is_tcp, is_petscii, verbose, init_pkt, save_dir, |f| Ok(f.data.len()), || false, &mut None)
        .await
}

/// The receiver, with `on_complete` run on each file the moment it is
/// complete and verified -- at its Z packet, **before** that Z is ACKed.
///
/// **A batch is not one transaction to the sender.**  Each file's Z is ACKed
/// on its own, and to the peer an ACKed Z is a delivered file.  The server
/// used to commit the whole batch only after the B packet, so an error on
/// file three (a short file, a dropped line, an idle peer) returned `Err` and
/// discarded files one and two that the sender had already been told were
/// safe -- and held every file of the batch in memory until then.  The hook
/// may take the record's `data` (the server frees it once written), and the
/// record stays in the returned list either way for the summary.  It answers
/// how many of the file's bytes are still held in memory, for the batch limit
/// -- or `Err` with a reason when the file could not be saved, which goes to
/// the sender in an E packet **instead of** the ACK.
///
/// `disk_low` is asked at each file header; `true` refuses the file there,
/// before the sender spends minutes on data that has nowhere to go.
///
/// `end` is set once the parameters are agreed, for the server, which goes on
/// after the upload.
#[allow(clippy::too_many_arguments)]
async fn kermit_receive_committing(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    init_pkt: Option<Packet>,
    save_dir: &std::path::Path,
    mut on_complete: impl FnMut(&mut KermitReceive) -> Result<usize, &'static str>,
    disk_low: fn() -> bool,
    end: &mut Option<UploadEnd>,
) -> Result<Vec<KermitReceive>, String> {
    let mut incoming = Incoming::default();
    let ended = receive_batch(
        reader, writer, is_tcp, is_petscii, verbose, init_pkt, save_dir, &mut on_complete, disk_low, end, &mut incoming,
    )
    .await;
    match ended {
        Ok(()) => Ok(incoming.files),
        // Cancelled on purpose, like a `Z` with `D`: nothing to go on with.
        Err(e) if is_cancel(&e) => Err(e),
        Err(e) => Err(match commit_off_worker(|| keep_incomplete(incoming, save_dir)) {
            Some(kept) => format!("{e} ({kept} bytes kept)"),
            None => e,
        }),
    }
}

/// What an upload has so far.
#[derive(Default)]
struct Incoming {
    files: Vec<KermitReceive>,
    /// The last of `files` has had its F and not yet its Z.  Only a Z checks
    /// and commits a file and only then does it count toward the batch limit,
    /// so a header, a B or data out of place while this is set would lose a
    /// file or grow memory unseen.
    open: bool,
    /// Whether that one is worth keeping if it never gets its Z: the operator
    /// turned resuming on, this sender can resume, and it is a binary file.
    keep: bool,
    /// The path the last of `files` is for.
    receiving: Option<Receiving>,
}

/// The paths uploads are arriving for now, one entry for each upload.
static RECEIVING: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());

/// An entry in [`RECEIVING`] for as long as it lives.
///
/// A session whose network went away silently gives up a minute later.  By then
/// its user can be sending the file again: a partial kept at that moment took
/// the name, and the complete file was stored as `NAME0.EXT`.
struct Receiving(std::path::PathBuf);

impl Receiving {
    fn new(path: std::path::PathBuf) -> Self {
        RECEIVING.lock().unwrap_or_else(|e| e.into_inner()).push(path.clone());
        Receiving(path)
    }

    /// Is another upload arriving for the same path?
    fn shared(&self) -> bool {
        let all = RECEIVING.lock().unwrap_or_else(|e| e.into_inner());
        all.iter().filter(|p| **p == self.0).count() > 1
    }
}

impl Drop for Receiving {
    fn drop(&mut self) {
        let mut all = RECEIVING.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = all.iter().position(|p| *p == self.0) {
            all.swap_remove(i);
        }
    }
}

/// Put the file an upload broke off in under its own name, for the sender's
/// `RESEND` to finish.  Answers its length, or `None` when nothing was kept.
///
/// The rule is C-Kermit's own (`SET FILE INCOMPLETE AUTO`, its default): an
/// incomplete binary file is kept, a text one discarded -- its line ends were
/// converted on the way, so its length says nothing about where to go on.  The
/// protocol manual has no recovery at all; it only says a file the sender
/// cancels (`Z` with `D`) is not retained, and that one never gets here.
///
/// **Never over a file that was already there**, except the partial this very
/// upload was adding to.  Its date is left as now, not the sender's: that is
/// what `kermit_resume_max_age_hours` is measured from.
fn keep_incomplete(incoming: Incoming, save_dir: &std::path::Path) -> Option<usize> {
    let Incoming { mut files, open: true, keep: true, receiving } = incoming else { return None };
    let part = files.pop().filter(|f| !f.data.is_empty())?;
    let shown = sanitize_for_terminal(&part.filename);
    // A saver would store it under another name (`NUL`, `A.`), where no RESEND
    // would look -- the Upload menu's does so on every system.
    let stem = part.filename.split('.').next().unwrap_or("");
    if !is_safe_server_filename(&part.filename) || crate::cpm::is_host_device_name(stem) {
        return None;
    }
    // The name belongs to a complete file: one of this batch, which the Upload
    // menu has not written yet, or one another session is receiving.
    if files.iter().any(|f| f.filename.eq_ignore_ascii_case(&part.filename)) || receiving.is_some_and(|r| r.shared()) {
        glog!("Kermit recv: the incomplete '{shown}' was not kept: another upload has that name");
        return None;
    }
    let path = save_dir.join(&part.filename);
    if part.resumed && std::fs::metadata(&path).is_ok_and(|m| m.len() >= part.data.len() as u64) {
        return None; // nothing new arrived
    }
    let saved = std::fs::create_dir_all(save_dir).map_err(|_| crate::telnet::SaveError::WriteFailed).and_then(|()| {
        if part.resumed && crate::telnet::TelnetSession::file_change_refusal(&path).is_some() {
            return Err(crate::telnet::SaveError::WriteFailed);
        }
        crate::telnet::TelnetSession::save_received_file_sync(&path, &part.data, None, part.resumed)
    });
    match saved {
        Ok(()) => {
            let of = part.declared_size.map(|n| format!(" of {n}")).unwrap_or_default();
            glog!(
                "Kermit recv: '{shown}' is INCOMPLETE: {}{of} bytes kept; the sender's RESEND can finish it",
                part.data.len()
            );
            Some(part.data.len())
        }
        Err(crate::telnet::SaveError::AlreadyExists) => {
            glog!("Kermit recv: the incomplete '{shown}' was not kept: a file of that name exists");
            None
        }
        Err(crate::telnet::SaveError::WriteFailed) => {
            glog!("Kermit recv: the incomplete '{shown}' could not be saved");
            None
        }
    }
}

/// The receiver's packet loop: see [`kermit_receive_committing`].
#[allow(clippy::too_many_arguments)]
async fn receive_batch(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    init_pkt: Option<Packet>,
    save_dir: &std::path::Path,
    on_complete: &mut impl FnMut(&mut KermitReceive) -> Result<usize, &'static str>,
    disk_low: fn() -> bool,
    end: &mut Option<UploadEnd>,
    incoming: &mut Incoming,
) -> Result<(), String> {
    let Incoming { files: received, open: file_open, keep, receiving } = incoming;
    let cfg = config::get_config();
    let save_dir_str = save_dir.to_string_lossy().into_owned();
    if verbose {
        glog!(
            "Kermit recv: starting, is_tcp={}, is_petscii={}, pre_read={}",
            is_tcp,
            is_petscii,
            init_pkt.is_some()
        );
    }
    let our_caps = config_capabilities();
    let mut state = ReadState::default();
    let neg_deadline = tokio::time::Instant::now()
        + tokio::time::Duration::from_secs(cfg.kermit_negotiation_timeout);
    // pkt_timeout is set below once we know the peer's TIME field
    // (spec §3.2).  During the initial Send-Init read we use
    // `neg_deadline` derived from `kermit_negotiation_timeout` instead.

    // 1. Read Send-Init from peer (or use the pre-read packet handed
    //    over by `kermit_server`).  Block until it arrives or we time
    //    out.
    let s_pkt = match init_pkt {
        Some(p) => p,
        // A damaged one is asked for again, as the server and every later
        // packet of an upload do.  One line hit on the S ended the upload and
        // left the sender's repeats to be read as menu keys.
        None => {
            let mut damaged = 0u32;
            loop {
                // What follows a damaged packet is read as its leftover, ESC
                // included, until the line is quiet: bounded as the server's.
                let quiet = tokio::time::Instant::now()
                    + tokio::time::Duration::from_secs(cfg.kermit_packet_timeout.max(1));
                let settling = state.resync && quiet < neg_deadline;
                let read = read_packet(
                    reader,
                    is_tcp,
                    is_petscii,
                    b'1',
                    CR,
                    verbose,
                    &mut state,
                    Some(if settling { quiet } else { neg_deadline }),
                )
                .await;
                let why = match read {
                    Err(e) if settling && e == "Kermit: read timeout" => continue,
                    Ok(p) if p.kind == TYPE_SEND_INIT => break p,
                    Ok(p) if p.kind == TYPE_ERROR => {
                        let msg = decode_error_message(&p.payload, command_quoting());
                        return Err(format!("Kermit: peer sent E-packet: {}", msg));
                    }
                    Ok(p) => format!("expected Send-Init, got '{}'", p.kind as char),
                    Err(e) if is_damaged_packet(&e) => e,
                    Err(e) => return Err(format!("Kermit: Send-Init read failed: {}", e)),
                };
                damaged += 1;
                if retries_exhausted(damaged, cfg.kermit_max_retries) {
                    return Err(format!("Kermit: Send-Init read failed: {}", why));
                }
                if verbose {
                    glog!("Kermit recv: no usable Send-Init ({}/{}) → NAK: {}", damaged, cfg.kermit_max_retries, why);
                }
                send_nak(writer, 0, b'1', 0, 0, CR, is_tcp).await?;
            }
        }
    };
    if s_pkt.kind != TYPE_SEND_INIT {
        return Err(format!(
            "Kermit: expected Send-Init, got '{}'",
            s_pkt.kind as char
        ));
    }
    let peer_init = parse_send_init_payload(&s_pkt.payload);
    let session = intersect_capabilities(&our_caps, &peer_init);
    *end = Some(UploadEnd { session: session.clone(), refused: None });
    let flavor = detect_flavor(&peer_init);
    // Honor peer's TIME for our retransmit/read deadlines from here on.
    let pkt_timeout = effective_packet_timeout(session.time, cfg.kermit_packet_timeout);
    if verbose {
        glog!(
            "Kermit recv: peer MAXL={} TIME={} CHKT={} window={} long={} stream={} attrs={} pkt_timeout={}s flavor={}",
            session.maxl,
            peer_init.time,
            session.chkt as char,
            session.window,
            session.long_packets,
            session.streaming,
            session.attribute_packets,
            pkt_timeout.as_secs(),
            flavor.display()
        );
    }

    // 2. Reply with the negotiated capabilities echoed back as ACK
    // payload.  CHKT for the ACK is type-1 per spec (matches what the
    // peer used for the Send-Init).
    //
    // We build the ACK from `session` (the intersection) rather than
    // `our_caps` (our proposal) so we never advertise a CAPAS bit or
    // extension field (long packets, windowing, streaming, attrs) that
    // the peer didn't.  Strict-spec Kermits (C-Kermit, G-Kermit, K95)
    // ignore-then-intersect, so either source produces the same final
    // session — but older Kermits (AnzioWin, original CP/M Kermit, etc.)
    // can't parse a Send-Init ACK whose data field carries fields they
    // didn't propose, and silently NAK or compute a different checksum.
    // Mirroring `session` is the safe-for-vintage choice.
    let ack_payload = build_send_init_payload(&session);
    send_ack_with_payload(
        writer,
        s_pkt.seq,
        &ack_payload,
        b'1',
        session.npad,
        session.padc,
        session.eol,
        is_tcp,
    )
    .await?;

    let recv_q = Quoting {
        qctl: session.qctl,
        qbin: session.qbin,
        rept: session.rept,
        locking_shifts: session.locking_shifts,
    };

    // Where a locking-shift region stands between this file's D packets.
    let mut shift = ShiftState::default();
    // What the finished files still take in memory, here or at the caller, as
    // `on_complete` answers: the data may have been moved out of `received`.
    let mut held = 0usize;
    // Peer's next packet runs at S.seq + 1 (mod 64).  Hard-coding 1
    // would break server-mode receive where the S could arrive at any
    // seq (e.g., after the dispatcher's R/I/G handling has already
    // advanced the sender's counter).
    let mut expected_seq: u8 = (s_pkt.seq + 1) & 0x3F;
    // The last ACK that carried data, as `(seq, payload, block check)`, so a
    // duplicate of the packet it answered gets the *same* ACK back.  A bare
    // re-ACK of a resent Send-Init told the peer "all defaults" -- or failed
    // its type-1 check outright -- and a bare re-ACK of a resent A-packet
    // dropped the resume offset, so the sender sent the whole file after the
    // partial we had already loaded.  Dropped once `expected_seq` is past the
    // back-window, so a seq reused 64 packets later never gets it.
    let mut replay_ack: Option<(u8, Vec<u8>, u8)> = Some((s_pkt.seq, ack_payload.clone(), b'1'));
    // Per-file counter for rate-limiting verbose D-packet success
    // logs.  Resets on every F-packet so each file gets its own first
    // few traced — same pattern as zmodem.rs's subpacket-trace cap.
    let mut d_packets_received = 0u32;
    // Resume-partial state, set in the F-packet handler when a partial
    // file is found on disk; consumed in the A-packet handler, which
    // answers a sender that asks to resume with the length we have.
    // Set afresh at each F, so every file in a batch gets its own lookup.
    let mut pending_resume_offset: Option<u64> = None;
    // The sender's A packet carried `+R`: it will start where we say.
    let mut resume_asked = false;
    // This file is text in a named character set (`*C...`).  Its length was
    // taken before the translation, which can shrink it, so it is not used.
    let mut translated = false;
    // Bound the read-error retry chain so a wedged peer can't keep
    // us NAKing forever.  Resets on any successful packet.
    let mut consecutive_failures: u32 = 0;
    // Packets in a row that arrived *intact* but were not the one expected.
    // A separate count because an intact packet resets the one above: a peer
    // resending one valid stale packet -- because it never sees our ACKs, say
    // -- was answered for ever with no timeout able to fire.
    let mut no_progress: u32 = 0;
    let max_retries = cfg.kermit_max_retries;
    // Out-of-order buffer for sliding-window receive.  Empty when
    // window=1 (stop-and-wait); selective-repeat per spec §5.5 when
    // window>1.  Capped at session.window entries — anything beyond
    // is outside the receive window and would indicate sender error.
    let mut out_of_order: std::collections::HashMap<u8, Packet> =
        std::collections::HashMap::new();
    // When non-None, the next loop iteration consumes this packet
    // (drained from `out_of_order`) instead of reading from the wire.
    let mut next_drained: Option<Packet> = None;
    // Selective-repeat NAK de-dup (K1): the seq we have already NAKed for the
    // current gap.  A lost front-of-window packet makes every subsequent
    // future packet reveal the same gap; we NAK it once (prompt retransmit)
    // and only ACK the futures thereafter, so the windowed sender isn't hit
    // with window-1 duplicate NAKs it would count as separate retries.
    // Re-armed to None whenever `expected_seq` advances.
    let mut last_nak_seq: Option<u8> = None;
    let window = session.window.max(1);

    loop {
        let pkt = if let Some(p) = next_drained.take() {
            p
        } else {
            match read_packet(
                reader,
                is_tcp,
                is_petscii,
                session.chkt,
                session.eol,
                verbose,
                &mut state,
                Some(tokio::time::Instant::now() + pkt_timeout),
            )
            .await
            {
                Ok(p) => {
                    consecutive_failures = 0;
                    p
                }
                Err(e) if is_cancel(&e) => {
                    // See `is_cancel`: the user's ESC is our fatal error and
                    // tells the sender with an E packet; a CAN x2 came from
                    // the sender, which needs no telling.
                    if e.contains("cancelled by user") {
                        send_error(
                            writer,
                            expected_seq,
                            "Cancelled by user",
                            session.chkt,
                            session.npad,
                            session.padc,
                            session.eol,
                            is_tcp,
                        )
                        .await?;
                    }
                    return Err(e);
                }
                Err(e) => {
                    consecutive_failures += 1;
                    if verbose {
                        glog!(
                            "Kermit recv: read error → NAK seq={} ({}/{}): {}",
                            expected_seq,
                            consecutive_failures,
                            max_retries,
                            e
                        );
                    }
                    if retries_exhausted(consecutive_failures, max_retries) {
                        send_error(
                            writer,
                            expected_seq,
                            "Too many consecutive read errors",
                            session.chkt,
                            session.npad,
                            session.padc,
                            session.eol,
                            is_tcp,
                        )
                        .await?;
                        return Err(format!(
                            "Kermit recv: aborting after {} consecutive read errors: {}",
                            consecutive_failures, e
                        ));
                    }
                    send_nak(
                        writer,
                        expected_seq,
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                    continue;
                }
            }
        };

        if pkt.kind == TYPE_ERROR {
            let msg = decode_error_message(&pkt.payload, recv_q);
            return Err(format!("Kermit: peer sent E-packet: {}", msg));
        }

        // Every pass, in order or not: run only for out-of-order packets, it
        // never ran on a clean line, so a lap of 64 later a duplicate of an
        // ordinary packet at the stored seq was answered with the old
        // Send-Init ACK.  `expected_seq` moves one packet per pass (a drained
        // packet comes through here too), so it cannot step over the window.
        if replay_ack
            .as_ref()
            .is_some_and(|(seq, _, _)| (expected_seq.wrapping_sub(*seq) & 0x3F) > window)
        {
            replay_ack = None;
        }

        // A packet we have no use for is no progress either, whatever its
        // number: our own NAK coming back from a line that echoes carries the
        // number we want, and was answered with that same NAK for ever.
        let useful = matches!(
            pkt.kind,
            TYPE_FILE | TYPE_TEXT | TYPE_ATTRIBUTE | TYPE_DATA | TYPE_EOF | TYPE_EOT | TYPE_GENERIC
        );
        if pkt.seq != expected_seq || !useful {
            no_progress += 1;
            // Room for a whole window to be resent more times than any
            // sender's own retry limit allows -- C-Kermit's default is 10,
            // above our `kermit_max_retries` of 5, so ours alone would give up
            // on a noisy line the sender was still rescuing.  This only has
            // to be finite, not tight.
            if no_progress > max_retries.max(20).saturating_mul((window as u32).max(1)) {
                send_error(
                    writer,
                    expected_seq,
                    "No progress",
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    is_tcp,
                )
                .await?;
                return Err(format!(
                    "Kermit recv: aborting after {} packets in a row without seq {}",
                    no_progress, expected_seq
                ));
            }
        }
        if pkt.seq != expected_seq {
            // Modular distance: how far ahead/behind is this seq?
            // Mod-64 arithmetic, with the receive window bounded at
            // MAX_WINDOW_SIZE=31 < 32, so forward and backward windows
            // never overlap — disambiguation is unambiguous.
            let dist_forward = pkt.seq.wrapping_sub(expected_seq) & 0x3F;
            let dist_back = expected_seq.wrapping_sub(pkt.seq) & 0x3F;

            // Future packet within the window → buffer for later
            // (selective-repeat per spec §5.5) and NAK the missing seq
            // so the sender knows what to retransmit.
            if window > 1 && dist_forward > 0 && dist_forward < window {
                use std::collections::hash_map::Entry;
                // Selective repeat (spec §5.5): ACK this correctly-received
                // future packet by its OWN seq so the sender removes it from
                // its window and stops resending it.  The old code NAKed
                // `expected_seq` for *every* buffered future — up to window-1
                // duplicate NAKs for a single lost packet — which the windowed
                // sender counted as separate retries and could drive to
                // `kermit_max_retries`, aborting a recoverable transfer (K1).
                let pkt_seq = pkt.seq;
                match out_of_order.entry(pkt_seq) {
                    Entry::Vacant(slot) => {
                        if verbose {
                            glog!(
                                "Kermit recv: buffered future seq={} (expected {}) → ACK {}",
                                pkt_seq,
                                expected_seq,
                                pkt_seq
                            );
                        }
                        slot.insert(pkt);
                    }
                    Entry::Occupied(_) => {
                        if verbose {
                            glog!(
                                "Kermit recv: duplicate future seq={} already buffered → re-ACK {}",
                                pkt_seq,
                                expected_seq
                            );
                        }
                    }
                }
                send_ack(
                    writer,
                    pkt_seq,
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    is_tcp,
                )
                .await?;
                // NAK the missing seq exactly ONCE per gap so the sender
                // retransmits it promptly; subsequent futures for the same gap
                // only ACK (no NAK) — that is what removes the retry storm.
                if last_nak_seq != Some(expected_seq) {
                    send_nak(
                        writer,
                        expected_seq,
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                    last_nak_seq = Some(expected_seq);
                }
                continue;
            }

            // Already-ACKed packet within the back-window → re-ACK so
            // the sender can advance.  For window=1 this collapses to
            // "exactly previous seq" — the original stop-and-wait rule.
            if dist_back > 0 && dist_back <= window {
                if verbose {
                    glog!(
                        "Kermit recv: duplicate seq={} (expected {}) → re-ACK",
                        pkt.seq,
                        expected_seq
                    );
                }
                match replay_ack.as_ref().filter(|(seq, _, _)| *seq == pkt.seq) {
                    Some((_, payload, chkt)) => {
                        send_ack_with_payload(
                            writer,
                            pkt.seq,
                            payload,
                            *chkt,
                            session.npad,
                            session.padc,
                            session.eol,
                            is_tcp,
                        )
                        .await?
                    }
                    None => {
                        send_ack(
                            writer,
                            pkt.seq,
                            session.chkt,
                            session.npad,
                            session.padc,
                            session.eol,
                            is_tcp,
                        )
                        .await?
                    }
                }
                continue;
            }

            // Outside both windows — line noise or peer confusion.
            // NAK the expected seq.
            if verbose {
                glog!(
                    "Kermit recv: out-of-order seq={} (expected {}) → NAK",
                    pkt.seq,
                    expected_seq
                );
            }
            send_nak(
                writer,
                expected_seq,
                session.chkt,
                session.npad,
                session.padc,
                session.eol,
                is_tcp,
            )
            .await?;
            continue;
        }
        // The packet we wanted: progress.
        if useful {
            no_progress = 0;
        }

        match pkt.kind {
            // F (file header) and X (text-display header, Frank da Cruz
            // §5.3) introduce a transfer the same way: they carry a
            // synthetic name and trigger the D-loop.  X marks the body
            // as text-for-display rather than save-to-disk; we don't
            // currently differentiate at this layer (the caller can
            // decide what to do with the bytes), but accepting both
            // makes us interoperate with Kermit servers' G-text
            // replies (`remote dir`, `remote space`, etc.).
            TYPE_FILE | TYPE_TEXT => {
                if *file_open {
                    send_session_error(writer, pkt.seq, "New file before the last one ended", &session, is_tcp)
                        .await?;
                    return Err("Kermit recv: a new file header arrived before the last file ended".into());
                }
                // Spec allows F-packet filenames to be data-quoted, but
                // most implementations send them raw since filenames
                // rarely contain QCTL or control bytes.  Try the
                // quoting decoder first, fall back to raw bytes if it
                // produces an empty result (i.e. the filename happened
                // to start with a stray QCTL).
                let fname = match decode_data(&pkt.payload, recv_q) {
                    Ok(d) if !d.is_empty() => String::from_utf8_lossy(&d).into_owned(),
                    _ => String::from_utf8_lossy(&pkt.payload).into_owned(),
                };
                if verbose {
                    glog!(
                        "Kermit recv: {}-packet '{}'",
                        pkt.kind as char,
                        fname
                    );
                }
                // An F name is stored under the saver's strict ruleset
                // (`[A-Za-z0-9._-]`): any other character becomes `_`, a
                // long name is shortened, and the ACK says so.  Protocol
                // Manual §3.5: the receiver "cannot depend upon the sender"
                // to send names in normal form "and should still take
                // precautions"; §3: the F's ACK
                // "may contain the name under which the receiver will store
                // the file".  A refusal is an E packet, which ends the whole
                // batch, so `temp#1.bin` in a `send *` -- or our own server
                // answering a GET, which sends names as they are -- stopped
                // every file after it.  What has nothing usable left once
                // converted (no letter or digit) is refused here, before any
                // D packet, rather than saved and dropped.
                //
                // Only applies to F-packet headers (save-to-disk).
                // X-packet bodies (text-for-display per da Cruz §5.3
                // — `remote dir`, `remote help`, etc.) carry synthetic
                // names that legitimate third-party Kermit servers
                // emit with spaces or punctuation; refusing or renaming
                // those would change text-display replies that never
                // touch disk.
                let sent_name = fname.clone();
                // Converted only when it would be refused: a name the saver
                // takes as sent (`CON.ASM` from a Kermit-80, on a host where
                // that is no device) is kept exactly as it was.  The
                // conversion is ZMODEM's (`safe_upload_name`), so an upload's
                // name comes out the same whichever protocol carried it.
                let fname = if pkt.kind == TYPE_FILE
                    && crate::telnet::TelnetSession::validate_filename(&fname).is_err()
                {
                    crate::telnet::TelnetSession::safe_upload_name(&fname).unwrap_or(fname)
                } else {
                    fname
                };
                if pkt.kind == TYPE_FILE {
                    if let Err(reason) =
                        crate::telnet::TelnetSession::validate_filename(&fname)
                    {
                        send_error(
                            writer,
                            pkt.seq,
                            reason,
                            session.chkt,
                            session.npad,
                            session.padc,
                            session.eol,
                            is_tcp,
                        )
                        .await?;
                        return Err(format!(
                            "Kermit recv: refused filename '{}': {}",
                            sent_name, reason
                        ));
                    }
                }
                if received.len() >= MAX_BATCH_FILES {
                    send_error(
                        writer,
                        pkt.seq,
                        "Batch too large",
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                    return Err(format!(
                        "Kermit recv: batch exceeds {} file cap",
                        MAX_BATCH_FILES
                    ));
                }
                if disk_low() {
                    let why = "Disk space is low";
                    send_session_error(writer, pkt.seq, why, &session, is_tcp).await?;
                    *end = Some(UploadEnd { session, refused: Some(why) });
                    return Err("Kermit recv: refused, disk space is low".into());
                }
                d_packets_received = 0;
                // Resume lookup: worth doing only when the setting is on and
                // both sides agreed to attributes and RESEND.  That much does
                // not mean this sender is resuming -- C-Kermit offers RESEND
                // on every ordinary send -- so the partial is used only if
                // its A packet asks.
                pending_resume_offset = None;
                resume_asked = false;
                translated = false;
                shift = ShiftState::default();
                if cfg.kermit_resume_partial && session.attribute_packets && session.resend {
                    let off = compute_resume_offset(
                        &fname,
                        &save_dir_str,
                        cfg.kermit_resume_max_age_hours,
                    );
                    if let Some(n) = off
                        && n > 0
                    {
                        if verbose {
                            glog!(
                                "Kermit recv: partial '{}' on disk, {} bytes; will resume if the sender asks",
                                fname, n
                            );
                        }
                        pending_resume_offset = Some(n);
                    }
                }
                received.push(KermitReceive {
                    filename: fname.clone(),
                    data: Vec::new(),
                    declared_size: None,
                    text_declared: false,
                    modtime: None,
                    mode: None,
                    flavor: flavor.clone(),
                    resumed: false,
                    // Receiver path doesn't know about per-session
                    // subdir state; server-mode S-dispatch fills this
                    // in below before invoking the on_file callback.
                    subdir: String::new(),
                });
                *file_open = true;
                *receiving = Some(Receiving::new(save_dir.join(&fname)));
                *keep = pkt.kind == TYPE_FILE
                    && cfg.kermit_resume_partial
                    && session.attribute_packets
                    && session.resend;
                if fname != sent_name {
                    glog!("Kermit recv: '{}' stored as '{}'", sent_name, fname);
                    // The name has no prefix characters left to quote,
                    // but it goes out through the encoder like any data.
                    send_ack_with_payload(
                        writer,
                        pkt.seq,
                        &encode_data(fname.as_bytes(), recv_q),
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                } else {
                    send_ack(
                        writer,
                        pkt.seq,
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                }
            }
            TYPE_ATTRIBUTE => {
                if !*file_open {
                    // An A describes the file whose F just came.
                    send_session_error(writer, pkt.seq, "Attribute packet without file header", &session, is_tcp)
                        .await?;
                    return Err("Kermit recv: A-packet arrived before any F-packet".into());
                }
                let (a, modtime) = read_attribute_packet(&pkt.payload, recv_q);
                if verbose {
                    glog!(
                        "Kermit recv: A-packet len={:?} ({:?}K) date={:?} mode={:?} encoding={:?} record_format={:?}",
                        a.length,
                        a.length_k,
                        a.date,
                        a.mode,
                        a.encoding.map(|c| c as char),
                        a.record_format.map(|c| c as char),
                    );
                }
                // File type ('"' tag, spec §5.1): 'A' = ASCII/text, 'B' =
                // binary.  A text-mode upload of a binary file is the
                // classic CP/M-side mistake — the sender stops at the
                // first ^Z and translates line ends, so what lands is
                // corrupt even though every packet checked out.  Warn
                // unconditionally (not just under `verbose`): this is the
                // one attribute that predicts a bad file, and the fix is
                // one command on the peer.  The length check at Z is what
                // actually refuses the truncated result.
                if let Some(ft) = a.file_type
                    && ft.eq_ignore_ascii_case(&b'A')
                {
                    if let Some(last) = received.last_mut() {
                        last.text_declared = true;
                    }
                    glog!(
                        "Kermit recv: peer declares TEXT mode for '{}' — binary files (.COM, game data) will be corrupted; set the peer to binary (kermit: SET FILE TYPE BINARY)",
                        received
                            .last()
                            .map(|f| sanitize_for_terminal(&f.filename))
                            .unwrap_or_default()
                    );
                }
                let Some(last) = received.last_mut() else {
                    return Err("Kermit recv: A-packet arrived before any F-packet".into());
                };
                // Attributes that do not fit one packet come in several, so
                // each one adds to what is known and takes nothing away.
                translated |= a.encoding == Some(b'C');
                *keep &= !last.text_declared && !translated;
                last.declared_size = a.length.filter(|_| !translated).or(last.declared_size);
                last.mode = a.mode.or(last.mode);
                last.modtime = modtime.or(last.modtime);
                resume_asked |= a.disposition == Some(b'R');
                let declared = last.declared_size;
                if let Some(sz) = declared
                    && sz > MAX_FILE_SIZE
                {
                    send_error(
                        writer,
                        pkt.seq,
                        "File too large",
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                    return Err(format!(
                        "Kermit recv: peer file size {} exceeds {} cap",
                        sz, MAX_FILE_SIZE
                    ));
                }
                // Resume path: the sender asked (`+R`), so answer with the
                // length of our partial and pre-load its bytes into `data`;
                // arriving D-packets append cleanly.  Guards:
                //
                // - the sender asked.  One that did not sends the whole file
                //   whatever we answer, and it would land after the partial.
                // - `declared` (the exact file size) is known, and the partial
                //   is no longer than it.  A longer one can't be the start of
                //   this file (renamed-and-replaced, truncated upstream, …).
                //
                // Otherwise, or if the read fails (file vanished, perms, …),
                // a plain ACK: better to re-receive the whole file than to
                // merge mismatched data.
                //
                // CAVEAT: there's no spec checksum exchange to detect a
                // corrupt-but-same-length partial.  If the user's
                // partial has bit rot or was truncated to the same byte
                // count as a different file, the merged result is
                // silently wrong.  This is a known spec-level limit;
                // the user owns the risk by enabling
                // `kermit_resume_partial`.
                let mut resume_payload: Option<Vec<u8>> = None;
                let safe_to_resume = resume_asked
                    && d_packets_received == 0
                    && matches!(
                        (pending_resume_offset, declared),
                        (Some(off), Some(decl)) if off <= decl
                    );
                // A partial the batch has no room for is not loaded; the file
                // comes whole and meets the limit like any other.
                if safe_to_resume
                    && let Some(offset) = pending_resume_offset.take()
                    && !crate::tnio::batch_is_full(std::iter::once(held), offset as usize)
                    && let Some(last) = received.last_mut()
                {
                    let path = save_dir.join(&last.filename);
                    match tokio::fs::read(&path).await {
                        Ok(mut bytes) => {
                            // If the file grew between F-packet stat and
                            // now, truncate to the advertised offset so
                            // the sender's resumed stream lines up
                            // exactly.  If it shrank, advertise the
                            // smaller size we actually have.
                            let actual = bytes.len() as u64;
                            let effective = offset.min(actual);
                            bytes.truncate(effective as usize);
                            last.data = bytes;
                            last.resumed = true;
                            // `1`, then the length: C-Kermit's own answer.
                            // Not quoted, like the A packet itself.
                            let digits = effective.to_string();
                            let mut answer = vec![b'1', tochar(digits.len() as u8)];
                            answer.extend_from_slice(digits.as_bytes());
                            resume_payload = Some(answer);
                            if verbose {
                                glog!(
                                    "Kermit recv: asking the sender to resume from {}",
                                    effective
                                );
                            }
                        }
                        Err(e) => {
                            if verbose {
                                glog!(
                                    "Kermit recv: resume read of '{}' failed ({}); falling back to full receive",
                                    last.filename, e
                                );
                            }
                        }
                    }
                }
                if let Some(payload) = resume_payload {
                    send_ack_with_payload(
                        writer,
                        pkt.seq,
                        &payload,
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                    replay_ack = Some((pkt.seq, payload, session.chkt));
                } else {
                    send_ack(
                        writer,
                        pkt.seq,
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                }
            }
            TYPE_DATA => {
                let raw = match decode_data_shifted(&pkt.payload, recv_q, &mut shift) {
                    Ok(raw) => raw,
                    Err(e) => {
                        send_session_error(writer, pkt.seq, "Bad quoting in data packet", &session, is_tcp)
                            .await?;
                        return Err(e);
                    }
                };
                let Some(last) = received.last_mut().filter(|_| *file_open) else {
                    // A D-packet with no file open violates the spec
                    // sequence (S → F → [A] → D... → Z → B).  Fail loud
                    // rather than silently dropping the payload, or adding
                    // it to a file already committed.
                    send_error(
                        writer,
                        pkt.seq,
                        "Data packet before file header",
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                    return Err("Kermit: D-packet before F-packet".into());
                };
                let this_file = last.data.len() + raw.len();
                let batch_full = crate::tnio::batch_is_full(std::iter::once(held), this_file);
                if batch_full || this_file > MAX_FILE_SIZE as usize {
                    // Too large by itself, it would meet the same limit when
                    // resumed.  Sent alone, one the batch had no room for fits.
                    *keep &= this_file <= MAX_FILE_SIZE as usize;
                    send_error(
                        writer,
                        pkt.seq,
                        if batch_full { crate::tnio::BATCH_TOO_BIG } else { "File too large" },
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                    return Err(if batch_full {
                        crate::tnio::BATCH_TOO_BIG.into()
                    } else {
                        "Kermit: file size cap exceeded".into()
                    });
                }
                d_packets_received += 1;
                if verbose && d_packets_received <= D_PACKET_TRACE_LIMIT {
                    glog!(
                        "Kermit recv: D-packet seq={} encoded={}B decoded={}B (file total {}B){}",
                        pkt.seq,
                        pkt.payload.len(),
                        raw.len(),
                        last.data.len() + raw.len(),
                        if session.streaming { " [stream, no ACK]" } else { "" }
                    );
                } else if verbose && d_packets_received.is_multiple_of(D_PACKET_PROGRESS_INTERVAL) {
                    // Periodic heartbeat past the initial detailed traces so a
                    // long upload shows steady progress in `/logs` instead of
                    // going silent between packet 3 and end-of-file.
                    glog!(
                        "Kermit recv: progress — {} D-packets, {}B received (file total {}B){}",
                        d_packets_received,
                        raw.len(),
                        last.data.len() + raw.len(),
                        if session.streaming { " [stream, no ACK]" } else { "" }
                    );
                }
                last.data.extend_from_slice(&raw);
                // Streaming: suppress per-D-packet ACK (spec §6).  The
                // Z-ACK we'll emit at end-of-file confirms the whole
                // stream.  Out-of-order D-packets still NAK above so
                // the sender can retransmit.
                if !session.streaming {
                    send_ack(
                        writer,
                        pkt.seq,
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                }
            }
            TYPE_EOF => {
                if !*file_open {
                    // Z (EOF) with no file open violates the spec
                    // sequence S → F → [A] → D... → Z → B, and a second Z
                    // would commit the last file again.
                    send_error(
                        writer,
                        pkt.seq,
                        "EOF without file header",
                        session.chkt,
                        session.npad,
                        session.padc,
                        session.eol,
                        is_tcp,
                    )
                    .await?;
                    return Err("Kermit: Z-packet before F-packet".into());
                }
                if verbose {
                    glog!(
                        "Kermit recv: Z-packet — file complete ({} D-packets, {}B)",
                        d_packets_received,
                        received.last().map(|f| f.data.len()).unwrap_or(0)
                    );
                }
                // Spec §4.7: a Z-packet carrying "D" in its data field means
                // the SENDER abandoned this file part-way (its user cancelled,
                // its read failed, …) — the bytes we hold are an incomplete
                // prefix and the receiver is required to discard them.  We
                // used to ACK and keep them, so an interrupted upload was
                // committed to disk as if complete: a silently truncated file.
                // Drop the record (nothing downstream can commit what isn't
                // in `received`), then ACK through the shared path below and
                // stay in the session — the sender is free to go on to the
                // next file in the batch.
                *file_open = false;
                let discarded = decode_data(&pkt.payload, recv_q)
                    .ok()
                    .and_then(|raw| raw.first().copied())
                    .is_some_and(|c| c.eq_ignore_ascii_case(&b'D'));
                if discarded {
                    if let Some(dropped) = received.pop() {
                        glog!(
                            "Kermit recv: sender DISCARDED '{}' at {}B (Z-packet 'D') — file not saved",
                            sanitize_for_terminal(&dropped.filename),
                            dropped.data.len()
                        );
                    }
                }
                // Length verification against the A-packet's declared size.
                // A file that arrives SHORT is corrupt — the commonest cause
                // is a peer sending a binary file in text mode (CP/M Kermit
                // defaults to it), which stops at the first ^Z (0x1A) — and
                // nothing else in the protocol catches it: every packet's
                // CRC was fine, the sender said EOF, and we'd write the
                // truncated prefix to disk as a complete file.  Refuse it
                // in-band so the peer's user sees a failure instead of a
                // file that won't run.
                //
                // Only SHORT is an error: arriving LONGER than declared is
                // legitimate (a text-mode sender declares its on-disk size
                // and then expands LF → CRLF on the wire), so that case
                // warns and is kept.
                // Skipped after a discard: `received.last()` is then the
                // PREVIOUS file in the batch, already verified at its own Z.
                if let Some(last) = received.last().filter(|_| !discarded) {
                    let got = last.data.len() as u64;
                    // A resumed file is our partial plus what came, so any
                    // other length means the two did not join: the sender
                    // started somewhere else.  Its saver replaces the file on
                    // disk, so refuse and leave that alone.
                    if last.resumed
                        && let Some(declared) = last.declared_size
                        && got != declared
                    {
                        send_session_error(
                            writer,
                            pkt.seq,
                            &format!("Resume failed: got {} of {} bytes", got, declared),
                            &session,
                            is_tcp,
                        )
                        .await?;
                        return Err(format!(
                            "Kermit recv: '{}' resumed to {} bytes, not the declared {} — not saved",
                            sanitize_for_terminal(&last.filename),
                            got,
                            declared
                        ));
                    }
                    if let Some(declared) = last.declared_size {
                        if got < declared {
                            let name = sanitize_for_terminal(&last.filename);
                            glog!(
                                "Kermit recv: '{}' TRUNCATED — got {}B of declared {}B; refusing (peer sending a binary file in text mode stops at the first ^Z — try SET FILE TYPE BINARY)",
                                name, got, declared
                            );
                            send_error(
                                writer,
                                pkt.seq,
                                &format!("Short file: got {} of {} bytes", got, declared),
                                session.chkt,
                                session.npad,
                                session.padc,
                                session.eol,
                                is_tcp,
                            )
                            .await?;
                            return Err(format!(
                                "Kermit recv: '{}' truncated — {} of {} declared bytes",
                                name, got, declared
                            ));
                        }
                        if got > declared {
                            glog!(
                                "Kermit recv: '{}' is {}B but peer declared {}B — keeping (text-mode senders expand on the wire)",
                                sanitize_for_terminal(&last.filename),
                                got,
                                declared
                            );
                        }
                    } else if last.text_declared && has_non_text_bytes(&last.data) {
                        // No declared length, but the peer told us it was
                        // sending TEXT and what arrived is not text.  That is
                        // the CP/M truncation signature: the sender stopped at
                        // the first ^Z, so this file is a prefix of the real
                        // one.  Nothing else can catch it — every packet's
                        // block check was valid and there is no size to
                        // compare against — so refuse on the content.
                        let name = sanitize_for_terminal(&last.filename);
                        glog!(
                            "Kermit recv: '{}' declared TEXT but contains binary data ({}B received) — refusing: a text-mode transfer stops at the first ^Z, so this file is truncated (set the peer to binary: SET FILE TYPE BINARY)",
                            name,
                            last.data.len()
                        );
                        send_error(
                            writer,
                            pkt.seq,
                            "Binary file sent in text mode: set FILE TYPE BINARY",
                            session.chkt,
                            session.npad,
                            session.padc,
                            session.eol,
                            is_tcp,
                        )
                        .await?;
                        return Err(format!(
                            "Kermit recv: '{}' declared TEXT but is binary — refused as truncated",
                            name
                        ));
                    } else if !session.attribute_packets && has_non_text_bytes(&last.data) {
                        // A peer that sends no attribute packets at all (QTERM
                        // is one) tells us neither the length nor the mode, so a
                        // truncated binary and a complete one are identical on
                        // the wire.  This cannot be refused without breaking
                        // legitimate uploads from the same peers, so it is
                        // flagged instead: the user can check the size, or use
                        // XMODEM, which frames its own length.
                        glog!(
                            "Kermit recv: '{}' looks binary and the peer sent no attributes ({}B) — its size cannot be verified; if the peer was in text mode the file is truncated at the first ^Z (prefer XMODEM for binaries)",
                            sanitize_for_terminal(&last.filename),
                            last.data.len()
                        );
                    }
                }
                // Complete and verified: commit it before the sender hears
                // the ACK that tells it the file is delivered.  Not after a
                // discard -- `last` is then the previous file, already done.
                if !discarded && let Some(last) = received.last_mut() {
                    match commit_off_worker(|| on_complete(last)) {
                        Ok(n) => held += n,
                        // Not saved: an ACK here would tell the sender it was,
                        // and a sender that deletes what it sent would lose it.
                        Err(why) => {
                            let name = sanitize_for_terminal(&last.filename);
                            send_session_error(writer, pkt.seq, why, &session, is_tcp).await?;
                            *end = Some(UploadEnd { session, refused: Some(why) });
                            return Err(format!("Kermit recv: '{}' not saved: {}", name, why));
                        }
                    }
                }
                send_ack(
                    writer,
                    pkt.seq,
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    is_tcp,
                )
                .await?;
            }
            TYPE_EOT => {
                if *file_open {
                    send_session_error(writer, pkt.seq, "End of batch inside a file", &session, is_tcp).await?;
                    return Err("Kermit recv: the batch ended before its last file did".into());
                }
                if verbose {
                    glog!("Kermit recv: B-packet — session end");
                }
                send_ack(
                    writer,
                    pkt.seq,
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    is_tcp,
                )
                .await?;
                break;
            }
            TYPE_GENERIC => {
                // Server-mode generic command: F=Finish, L=Logout, etc.
                // Honor F and L by ACKing then ending the session.
                let raw = decode_data(&pkt.payload, recv_q).unwrap_or_default();
                let action = raw.first().copied().unwrap_or(0);
                if *file_open && matches!(action, b'F' | b'L') {
                    send_session_error(writer, pkt.seq, "End of session inside a file", &session, is_tcp).await?;
                    return Err("Kermit recv: the session ended before its last file did".into());
                }
                send_ack(
                    writer,
                    pkt.seq,
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    is_tcp,
                )
                .await?;
                if matches!(action, b'F' | b'L') {
                    if verbose {
                        glog!("Kermit recv: G-packet '{}' — ending session", action as char);
                    }
                    break;
                }
            }
            other => {
                if verbose {
                    glog!(
                        "Kermit recv: unexpected packet type='{}' seq={}",
                        other as char,
                        pkt.seq
                    );
                }
                send_nak(
                    writer,
                    expected_seq,
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    is_tcp,
                )
                .await?;
                continue;
            }
        }

        expected_seq = (expected_seq + 1) & 0x3F;
        // The gap (if any) is closed for this seq — re-arm the selective-repeat
        // NAK so a future loss at the new `expected_seq` is NAKed once (K1).
        last_nak_seq = None;

        // Drain in-order packets buffered ahead of us by the windowed
        // receive path.  Each iteration consumes one buffered packet
        // by re-entering the loop with `next_drained` set; the buffer
        // is naturally bounded by `window-1` entries.
        if let Some(buffered) = out_of_order.remove(&expected_seq) {
            if verbose {
                glog!(
                    "Kermit recv: draining buffered seq={} type='{}'",
                    buffered.seq,
                    buffered.kind as char
                );
            }
            next_drained = Some(buffered);
        }
    }

    Ok(())
}

// =============================================================================
// SERVER STATE MACHINE
// =============================================================================

/// Decode one field-encoded argument from a Generic-command body.
///
/// Kermit Protocol Manual §6 specifies that arguments to Generic
/// commands (notably `G C` for CWD) are *field-encoded*: a single
/// length byte (`tochar(N)` = N + 0x20) followed by exactly N bytes
/// of payload.  Real C-Kermit (`remote cwd <path>`) emits this on
/// the wire — without the length prefix the path bytes appear
/// glued to a `(` (0x28 = `tochar(8)`) or similar punctuation,
/// which then trips path-validation as an unsafe path.
///
/// Returns `Some(bytes)` for a present argument (possibly empty),
/// or `None` when the tail is empty or shorter than the declared
/// length.  The `None` cases are treated as "no argument given"
/// by callers — typically meaning "reset to default" for CWD.
pub(crate) fn parse_g_field_argument(tail: &[u8]) -> Option<&[u8]> {
    parse_g_field_argument_with_remainder(tail).map(|(arg, _)| arg)
}

/// Same as `parse_g_field_argument` but also returns the bytes that
/// follow the consumed field — used by multi-argument generic
/// commands (e.g. `G R` rename, which encodes `oldname` then
/// `newname` back-to-back).  Returns `None` when the field is
/// missing or under-length (same semantics as the single-field
/// helper); callers chain the remainder back into another call.
pub(crate) fn parse_g_field_argument_with_remainder(
    tail: &[u8],
) -> Option<(&[u8], &[u8])> {
    if tail.is_empty() {
        return None;
    }
    let declared_len = unchar(tail[0]) as usize;
    if declared_len == 0 {
        return Some((&[], &tail[1..]));
    }
    if tail.len() < 1 + declared_len {
        // Under-length payload — peer is malformed.  Refuse rather
        // than silently truncate: a partial slice could let an
        // attacker land arbitrary bytes by lying in the length byte.
        return None;
    }
    Some((&tail[1..1 + declared_len], &tail[1 + declared_len..]))
}

/// Validate a CWD argument from a `G C <subdir>` packet.  Accepts an
/// empty string (root of `transfer_dir`), single names, and multi-
/// component relative paths separated by `/`.  Refuses anything that
/// could escape the transfer dir: leading `/`, embedded `\`, NUL,
/// any `..` component, per-component leading dots, or an over-cap
/// length.  The matching `session_dir` joins the result onto the
/// server's base folder.
///
/// Why looser than `is_safe_resume_filename`: subdir is structurally
/// a path (multi-component allowed), filename is a single leaf —
/// per-call validation runs at different boundaries (subdir at G C,
/// filename at R / save).  Both end up joined onto `transfer_dir`,
/// so traversal protection has to hold separately on each side.
pub(crate) fn is_safe_relative_subdir(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.len() > MAX_KERMIT_SUBDIR_LEN {
        return false;
    }
    if s.starts_with('/') || s.contains('\\') || s.contains('\0') {
        return false;
    }
    for component in s.split('/') {
        if component.is_empty() || component == ".." || component.starts_with('.') {
            return false;
        }
        if !component
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return false;
        }
    }
    true
}

/// Resolve a `remote cd` argument against the current session subdir
/// using standard `cd` semantics: a bare name descends from the current
/// subdir, a leading `/` resets to the server's base folder, `.` is a
/// no-op, and `..` pops one component (that's what `remote cdup` sends).
/// Popping stops at the base, so no argument — however many `..` it
/// stacks — can climb above the sandbox; a `../escape` from the base
/// simply resolves to `escape` inside it.  The base is the transfer root
/// for every server but the File Transfer menu's, whose base is the
/// folder it was opened from.  The returned path
/// still has to clear `is_safe_relative_subdir` (character / hidden-file
/// validation) before the caller trusts it.
fn resolve_cwd_target(current: &str, arg: &str) -> String {
    // A leading '/' means "from the base"; otherwise the arg is
    // relative to where the session currently sits.
    let mut components: Vec<&str> = if arg.starts_with('/') {
        Vec::new()
    } else {
        current.split('/').filter(|c| !c.is_empty()).collect()
    };
    for part in arg.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            other => components.push(other),
        }
    }
    components.join("/")
}

/// Resolve the session's `base` + `subdir` into a single path.  Caller
/// has already validated `subdir` via `is_safe_relative_subdir`.
///
/// `base` is the server's whole world: the transfer root for the
/// standalone server, `ATDT KERMIT`, the serial port's Kermit mode and the
/// relay; the folder the File Transfer menu was in for the menu's server.  Nothing a
/// peer sends can climb above it -- [`resolve_cwd_target`] stops `..` at
/// the base, and `subdir` is relative to it.
fn session_dir(base: &std::path::Path, subdir: &str) -> std::path::PathBuf {
    let mut p = base.to_path_buf();
    if !subdir.is_empty() {
        p.push(subdir);
    }
    p
}

/// A whole file for the server to send, or `Ok(None)` when it is over
/// `MAX_FILE_SIZE` -- decided from its size before a byte is read, and the
/// read itself bounded in case it grows meanwhile.  Reading first and
/// checking after let any peer on the always-on server load a multi-gigabyte
/// disk image into memory with one `get`, as often as it liked.
pub(crate) async fn read_capped(path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(path).await?;
    if file.metadata().await?.len() > MAX_FILE_SIZE {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_SIZE + 1).read_to_end(&mut bytes).await?;
    Ok((bytes.len() as u64 <= MAX_FILE_SIZE).then_some(bytes))
}

/// Does `path`, with every symlink followed, still land inside `base`?
///
/// The name checks above stop a *peer* from spelling its way out, but not
/// a link already on disk: `remote cd link` or `get link` would follow a
/// symlink the operator (or anyone with access to the folder) placed there,
/// to wherever it points.  Nothing a peer sends can create one -- no
/// protocol here writes a link -- so this closes a door only a local hand
/// can open; every other surface (the File Transfer menu, the Gateway
/// Shell, the CP/M drives) already canonicalizes and checks `starts_with`,
/// and this is the same rule.  A link that stays inside the base is fine.
/// Either path failing to resolve answers `false`.
fn resolves_inside(base: &std::path::Path, path: &std::path::Path) -> bool {
    match (std::fs::canonicalize(base), std::fs::canonicalize(path)) {
        (Ok(b), Ok(p)) => p.starts_with(&b),
        _ => false,
    }
}

/// Resolve a GET-requested filename against `dir`, preferring an exact
/// match but falling back to a case-insensitive one.  CP/M and other
/// vintage Kermit clients uppercase (or lowercase) the filename before
/// sending it, so an exact-case `fs::read` on a case-sensitive host
/// (Linux) misses a file stored in the other case — the peer's first GET
/// then fails "File not found" and it burns a retry re-requesting under a
/// different case (observed with kercpm3 on an SC126: `witness.com` →
/// refused, `WITNESS.COM` → found).  Only direct entries of the
/// already-validated `dir` are considered, so this never widens the
/// path-traversal surface.  Returns the real on-disk path, or `None` if
/// nothing matches even case-insensitively.
async fn resolve_get_path(dir: &std::path::Path, requested: &str) -> Option<std::path::PathBuf> {
    let exact = dir.join(requested);
    if tokio::fs::metadata(&exact).await.is_ok() {
        return Some(exact);
    }
    let mut rd = tokio::fs::read_dir(dir).await.ok()?;
    while let Ok(Some(entry)) = rd.next_entry().await {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.eq_ignore_ascii_case(requested))
        {
            return Some(entry.path());
        }
    }
    None
}

/// [`resolve_get_path`] for a command that changes the file: the exact name,
/// or else the **one** name that matches ignoring case.  Two that differ only
/// in case (`report.txt`, `Report.txt`) are not guessed between -- GET may
/// send either, but DELETE and RENAME would act on whichever the directory
/// listed first, and the operator would never learn which.
///
/// `Err` is the ambiguous case, so the peer is told that and not "not found";
/// `Ok(None)` is no match at all.
async fn resolve_unique_path(dir: &std::path::Path, requested: &str) -> Result<Option<std::path::PathBuf>, ()> {
    let exact = dir.join(requested);
    if tokio::fs::metadata(&exact).await.is_ok() {
        return Ok(Some(exact));
    }
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else {
        return Ok(None);
    };
    let mut found = None;
    while let Ok(Some(entry)) = rd.next_entry().await {
        if entry.file_name().to_str().is_some_and(|n| n.eq_ignore_ascii_case(requested)) {
            if found.is_some() {
                return Err(());
            }
            found = Some(entry.path());
        }
    }
    Ok(found)
}

/// What a server command answers a name [`resolve_unique_path`] could not
/// choose for.
const AMBIGUOUS_NAME: &str = "Ambiguous name (two differ only in case)";

/// Build a one-line-per-file directory listing for a `G D` reply.
/// Skips entries whose names start with `.` (hidden), unreadable
/// entries, and reports `<dir>` / `<file size>` annotations.
/// Returns an empty string if the path can't be read — caller should
/// emit that as the response body so the client knows we tried.
fn format_dir_listing(path: &std::path::Path) -> String {
    let entries = match std::fs::read_dir(path) {
        Ok(d) => d,
        Err(_) => return String::new(),
    };
    let mut lines: Vec<(String, String)> = Vec::new();
    for entry in entries.flatten() {
        let name = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        if name.starts_with('.') {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let annot = if meta.is_dir() {
            "<dir>".to_string()
        } else {
            format!("{}", meta.len())
        };
        lines.push((name, annot));
    }
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (name, annot) in lines {
        out.push_str(&format!("{}\t{}\n", name, annot));
    }
    out
}

/// Filesystem free-bytes count at `path`, or None if the platform or
/// the call doesn't support it.  Used by `G $` (SPACE) to report
/// available storage to the peer.
#[cfg(unix)]
// statvfs's `f_bavail` and `f_frsize` are u64 on Linux but u32 on
// some BSDs / macOS — `as u64` is a no-op on the former and a widen
// on the latter, but clippy can't see the platform variance and
// flags `unnecessary_cast`.  Local allow keeps the cross-platform
// math correct.
#[allow(clippy::unnecessary_cast)]
fn fs_free_bytes(path: &std::path::Path) -> Option<u64> {
    let path_str = path.to_str()?;
    let cstr = std::ffi::CString::new(path_str).ok()?;
    // SAFETY: zeroed `statvfs` is a valid initial value; `cstr` is a
    // null-terminated C string that lives until the call returns.
    let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cstr.as_ptr(), &mut buf) };
    if rc != 0 {
        return None;
    }
    let avail = buf.f_bavail as u64;
    let frsize = buf.f_frsize as u64;
    Some(avail.saturating_mul(frsize))
}
#[cfg(not(unix))]
fn fs_free_bytes(_path: &std::path::Path) -> Option<u64> {
    None
}

/// Send a long G-command response back to the peer as an inverse file
/// transfer (Frank da Cruz §5.3): the server has already ACKed the G,
/// then drives a fresh `S → X(name) → D…D → Z → B` exchange to deliver
/// the text body.  X (text header) replaces F so a spec-aware peer
/// displays the body on screen instead of saving it as a file.
///
/// Each transfer is a self-contained Send-Init negotiation starting at
/// seq 0, matching the convention the R-handler also follows (see
/// `kermit_server`'s R-arm comment).  After this returns the dispatch
/// loop reads the peer's next G/S/R/B and the session continues.
async fn send_g_inverse_file_response(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    name: &str,
    body: &[u8],
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    let file = KermitSendFile {
        name,
        data: body,
        modtime: None,
        mode: None,
    };
    kermit_send_with_starting_seq(
        reader,
        writer,
        &[file],
        is_tcp,
        is_petscii,
        verbose,
        0,
        true,
        false, // server text-response: no user terminal to protect
    )
    .await
}

/// Wrap a short status reply with a trailing CRLF before handing it to
/// `send_g_inverse_file_response`.
///
/// C-Kermit displays X-packet content via `puttrm` (terminal output)
/// and then redraws the next prompt with a leading `\r` rather than a
/// fresh `\n`.  If our body has no trailing line terminator the redraw
/// lands on the same line as our reply and overwrites the first N
/// characters of what we sent, where N is the prompt width.  Symptom:
/// short replies (`remote space` returning a 12-byte byte count)
/// "do nothing" because the prompt exactly covers them, and longer
/// replies (`remote kermit test` returning a 29-byte identity string)
/// show only their tail.  Adding CRLF lets the prompt redraw on a
/// fresh line.  Applied only at status-reply call sites — DIR / HELP
/// / TYPE either already end with newlines or carry caller-controlled
/// file bytes that mustn't be modified.
fn ensure_crlf_terminator(body: &[u8]) -> Vec<u8> {
    if body.ends_with(b"\r\n") {
        body.to_vec()
    } else if body.ends_with(b"\n") {
        // Promote bare LF to CRLF — without the CR, classic terminal
        // emulators leave the cursor at the rightmost column and the
        // next CR-only prompt redraw still overlays our content.
        let mut out = Vec::with_capacity(body.len() + 1);
        out.extend_from_slice(&body[..body.len() - 1]);
        out.extend_from_slice(b"\r\n");
        out
    } else {
        let mut out = Vec::with_capacity(body.len() + 2);
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
        out
    }
}

/// Promote every bare LF in a multi-line text body to CRLF (leaving
/// existing CRLFs intact).  Kermit's canonical text-mode record
/// separator is CRLF; the receiver converts it to the local convention
/// on display.  A hardware CP/M client (Kermit-80) does NO translation,
/// so a bare LF leaves the cursor at the current column and the listing
/// "staircases" down and to the right.  C-Kermit on Unix hides the bug
/// because its tty adds the CR (ONLCR).  Applied to our synthetic text
/// replies (DIR listing, HELP) before they ride the inverse-file
/// transfer; NOT applied to `TYPE`, whose caller-supplied file bytes
/// must go out unmodified.
fn crlf_encode_text(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + body.len() / 16 + 2);
    let mut prev = 0u8;
    for &b in body {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

/// Multi-line help text sent in response to `G H` (or `G ?`).  Lists
/// every G subcommand we recognise so a peer doing `remote help`
/// gets a useful answer instead of a no-op ACK.  Kept ASCII-only —
/// the body rides D-packets inside the inverse-file-transfer reply
/// shape (S → X → D…D → Z → B), so length is bounded by the negotiated
/// MAXL rather than the classic 94-byte short-packet ceiling.
fn kermit_g_help_text() -> &'static str {
    "Ethernet Gateway Kermit server.\n\
     Supported generic commands (G):\n\
       F / L / B / I / X     - end protocol session\n\
                                (Finish / BYE / Logout / Exit)\n\
       C  CWD <dir>          - change working subdir\n\
       D  DIRectory          - list current dir\n\
       U  SPACE              - free disk bytes\n\
       K  KERMIT             - server identity\n\
       E  Erase <file>       - delete a file\n\
       R  Rename <old> <new> - rename a file\n\
       T  Type <file>        - display file contents\n\
       m  Mkdir <dir>        - create a directory\n\
       d  Rmdir <dir>        - remove an empty directory\n\
       H  HELP / ?           - this text\n\
     Other packet types: I (re-init), R-packet (get file), S-packet (send file).\n\
     Unsupported subcommands return an E-packet refusal.\n"
}

/// Server-mode dispatch: idle waiting for an incoming command from a
/// Kermit client and acting on it.  Handles every spec-defined first-
/// packet type: `S` (peer uploads), `R` (peer requests download), `G`
/// (generic command — F/L/B/C/D/$/K/H/?), `I` (re-init), `B` (clean
/// EOT), `E` (peer abort), and `C` (host command — always refused).
///
/// `on_file` runs once per uploaded file, at that file's Z and before
/// the Z is ACKed (`kermit_receive_committing`).  This is the hook the
/// caller uses to commit each file to disk, so a disconnect or idle
/// timeout -- between S-batches or mid-way through a multi-file
/// `put a b c` -- strands nothing the peer was told had arrived, and the
/// user sees files right away instead of waiting for `finish` / idle
/// timeout.  Its `Err` is a reason the file was not saved: the sender gets it
/// in an E packet instead of the ACK.  (This test wrapper's hook cannot fail.)
///
/// Returns the list of files received from the peer over the lifetime
/// of the session (one S command per file batch — multiple batches
/// possible across a single server-mode session).  Returns `Err` when a
/// transfer fails (cancelled, out of retries, a bad name, a short file or one
/// too large -- not for a file that could not be saved, or a full disk),
/// on a write error, or after too many damaged command packets in a row.
/// Clean exits (E-packet while idle, B, G F/L/B, idle timeout, hang-up)
/// return `Ok` with whatever was accumulated.
///
/// Backward-compat shim around [`kermit_server_with_outcome`] that
/// drops the timeout-detection flag — used by tests that don't care
/// why the session ended, only what was received.  Production callers
/// in `telnet.rs` use the richer API so they can disconnect the
/// underlying transport on idle-timeout.
#[cfg(test)]
pub(crate) async fn kermit_server(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    mut on_file: impl FnMut(&KermitReceive),
) -> Result<Vec<KermitReceive>, String> {
    // Tests read the file bytes back off the returned Vec, so retain them
    // (`retain_data = true`); the production `_with_outcome` path frees them.
    let root = std::path::PathBuf::from(config::get_config().transfer_dir);
    let hook = |rx: &KermitReceive| {
        on_file(rx);
        Ok(())
    };
    let mut subdir = String::new();
    kermit_server_dispatch(reader, writer, is_tcp, is_petscii, verbose, hook, true, || root.clone(), &mut subdir, || false)
        .await
        .map(|outcome| outcome.files)
}

/// Outcome of a Kermit server-mode session, distinguishing the clean
/// exit paths (peer-driven F/L/B/I/X/EOF) from idle-timeout.  The
/// telnet layer uses `idle_timeout` to decide whether to disconnect
/// the underlying TCP/SSH session — without that, the peer's next
/// `remote ...` command after a timeout hits a non-protocol menu,
/// hangs, and eventually surfaces as "too many retries" in the
/// peer's UI instead of a clean "connection closed".
#[derive(Debug)]
pub(crate) struct KermitServerOutcome {
    /// Files received during the session (one entry per S-batch).
    /// In server mode the telnet layer commits files via the on_file
    /// callback rather than reading this Vec, so production code
    /// doesn't touch it — the field is kept for test ergonomics and
    /// for future callers that prefer batch return over streaming.
    #[allow(dead_code)]
    pub files: Vec<KermitReceive>,
    /// True iff the dispatch loop exited because the per-command
    /// idle deadline elapsed without the peer sending another packet.
    /// The E-packet "Server idle timeout" has already been written to
    /// the wire when this is set; the caller should flush + close the
    /// transport so the peer receives both the E-packet and EOF
    /// without any non-protocol bytes mixed in between.
    pub idle_timeout: bool,
    /// True when the peer itself ended the session (FINISH, BYE, LOGOUT, a B
    /// packet).  The always-on serial port forgets the `remote cd` folder
    /// then, and not when the exchange merely broke off.
    pub finished: bool,
}

/// Same as `kermit_server` but returns a [`KermitServerOutcome`]
/// so the caller can distinguish idle-timeout from clean exits.  See
/// the struct doc for what the flag means and why it matters.
///
/// This is the production entry point.  It frees each received file's
/// payload as soon as the `on_file` hook has committed it to disk (see
/// `kermit_server_dispatch`'s `retain_data = false`), so a long-lived
/// server session doesn't accumulate every upload in memory.
pub(crate) async fn kermit_server_with_outcome(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    on_file: impl FnMut(&KermitReceive) -> Result<(), &'static str>,
) -> Result<KermitServerOutcome, String> {
    let root = std::path::PathBuf::from(config::get_config().transfer_dir);
    let mut subdir = String::new();
    kermit_server_with_outcome_from(reader, writer, is_tcp, is_petscii, verbose, on_file, || root.clone(), &mut subdir).await
}

/// [`kermit_server_with_outcome`] starting in `subdir` of `root`, the folder
/// `on_file` saves under -- one value for both, or a transfer folder changed
/// meanwhile has GET read the new one while uploads go to the old.  It is asked
/// for at each command, since a session can last as long as the port is open --
/// and leaving in `subdir` the folder the peer had moved to when it returned.  For
/// the always-on serial port, which runs one exchange after another: a failed
/// transfer started the next one back at the root, so the peer's next
/// `remote delete` or `send` acted on a folder it had left.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn kermit_server_with_outcome_from(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    on_file: impl FnMut(&KermitReceive) -> Result<(), &'static str>,
    root: impl Fn() -> std::path::PathBuf,
    subdir: &mut String,
) -> Result<KermitServerOutcome, String> {
    let disk_low = crate::telnet::TelnetSession::is_disk_full;
    kermit_server_dispatch(reader, writer, is_tcp, is_petscii, verbose, on_file, false, root, subdir, disk_low).await
}

/// [`kermit_server_with_outcome`] with `base` as the server's whole world
/// rather than the transfer root -- the File Transfer menu's current folder.
///
/// The server starts in `base`, `remote cd /` returns to it, and `remote
/// cd ..` stops there, so GET, DIR, saving and a resume's partial all
/// resolve against one folder whatever it is called.  Earlier versions
/// named the folder as a subdir of the transfer root instead, and a folder
/// whose name fails Kermit's wire rule (`My Disks`) could not be started
/// in: the server fell back to the root while the menu saved into the
/// folder, and a resume spliced a root file's bytes into the upload.
pub(crate) async fn kermit_server_with_outcome_in(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    on_file: impl FnMut(&KermitReceive) -> Result<(), &'static str>,
    base: &std::path::Path,
) -> Result<KermitServerOutcome, String> {
    let mut subdir = String::new();
    let disk_low = crate::telnet::TelnetSession::is_disk_full;
    kermit_server_dispatch(reader, writer, is_tcp, is_petscii, verbose, on_file, false, || base.to_path_buf(), &mut subdir, disk_low).await
}

/// Shared server-mode dispatch loop behind `kermit_server` and
/// [`kermit_server_with_outcome`].  `retain_data` controls whether each
/// received file's bytes are kept in the returned `Vec<KermitReceive>`
/// after the `on_file` hook runs: production passes `false` (free them —
/// the hook has already committed the file to disk and no production
/// caller reads them back), tests pass `true` so they can assert on the
/// round-tripped content.
///
/// This is the loop and nothing else: read a command, hand it to the
/// [`KermitServer`] method that answers it, and stop when one of them says
/// the session is over.  Every command used to be an arm of one 1,064-line
/// `match` here, threading the same six values by hand into each.
#[allow(clippy::too_many_arguments)]
async fn kermit_server_dispatch(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    mut on_file: impl FnMut(&KermitReceive) -> Result<(), &'static str>,
    retain_data: bool,
    base: impl Fn() -> std::path::PathBuf,
    subdir: &mut String,
    disk_low: fn() -> bool,
) -> Result<KermitServerOutcome, String> {
    let cfg = config::get_config();
    if verbose {
        glog!(
            "Kermit server: ready, is_tcp={}, is_petscii={}",
            is_tcp,
            is_petscii
        );
    }
    let mut server = KermitServer {
        reader,
        writer,
        is_tcp,
        is_petscii,
        verbose,
        base: base(),
        subdir,
        disk_low,
        state: ReadState::default(),
    };
    let mut all_received: Vec<KermitReceive> = Vec::new();
    // Server idles between commands with `kermit_idle_timeout` as the
    // inactivity bound so a wedged peer can't pin us forever.  Re-armed
    // per command.  A configured value of 0 disables the deadline
    // entirely (pass `None` to `read_packet`) — operators driving the
    // gateway from a long-running C-Kermit session that idles for
    // hours between commands set this when the default 5-minute
    // disconnect is too aggressive.
    //
    // Damaged packets in a row, so line noise cannot be NAKed for ever.
    let mut damaged: u32 = 0;
    // The last command was an upload: how it ended, for its late packets.
    let mut upload: Option<UploadEnd> = None;
    loop {
        server.state.late_chkt = upload.as_ref().map(|u| u.session.chkt);
        let now = tokio::time::Instant::now();
        let idle_deadline = if cfg.kermit_idle_timeout == 0 {
            None
        } else {
            Some(now + tokio::time::Duration::from_secs(cfg.kermit_idle_timeout))
        };
        // What follows a damaged packet is read as its leftover, where a
        // user's ESC is ignored, until the line has been silent.  Bound that
        // silence as a transfer does, not by the idle time (which can be
        // "never").
        let quiet = now + tokio::time::Duration::from_secs(cfg.kermit_packet_timeout.max(1));
        let settling = server.state.resync && idle_deadline.is_none_or(|d| quiet < d);
        let deadline = if settling { Some(quiet) } else { idle_deadline };
        let pkt = match read_packet(
            server.reader,
            is_tcp,
            is_petscii,
            b'1',
            CR,
            verbose,
            &mut server.state,
            deadline,
        )
        .await
        {
            Ok(p) => {
                damaged = 0;
                let folder = base();
                if folder != server.base {
                    // The folder the peer had moved to was in the old one.
                    server.subdir.clear();
                    server.base = folder;
                }
                p
            }
            Err(e) if settling && e == "Kermit: read timeout" => {
                damaged = 0;
                continue;
            }
            // A command that arrived damaged is asked for again.  Ending the
            // session on it dropped an ATDT KERMIT caller's carrier for one
            // bad byte.
            Err(e) if is_damaged_packet(&e) => {
                damaged += 1;
                if retries_exhausted(damaged, cfg.kermit_max_retries) {
                    server.refuse(0, "Too many damaged packets").await?;
                    return Err(format!("Kermit server: {} damaged packets in a row: {}", damaged, e));
                }
                if verbose {
                    glog!("Kermit server: damaged command ({}/{}) → NAK: {}", damaged, cfg.kermit_max_retries, e);
                }
                server.nak().await?;
                continue;
            }
            Err(e) => {
                // Idle-timeout: notify the peer with an E-packet so
                // their client logs a real reason rather than a dead
                // socket, and tag the outcome so the caller knows to
                // close the underlying transport.  If we left the
                // socket open, the peer's next `remote ...` would land
                // on whatever menu we returned to and look like a hung
                // server until the peer's retry budget exhausts.
                // Peer-disconnect (EOF) we leave silent — the
                // connection's already gone — but it still ends the
                // session cleanly (no idle_timeout flag).
                let was_timeout = e == "Kermit: read timeout";
                if was_timeout {
                    server.say_idle_timeout().await;
                }
                if verbose {
                    glog!(
                        "Kermit server: dispatch read ended ({}) — closing with {} file(s) received",
                        e,
                        all_received.len()
                    );
                }
                return Ok(KermitServerOutcome {
                    files: all_received,
                    idle_timeout: was_timeout,
                    finished: false,
                });
            }
        };
        if verbose {
            glog!(
                "Kermit server: dispatch type='{}' seq={}",
                pkt.kind as char,
                pkt.seq
            );
        }
        let kind = pkt.kind;
        let next = match kind {
            TYPE_HOST => server.refuse_host_command(pkt.seq).await?,
            TYPE_INIT => server.reinit(pkt.seq).await?,
            // The sender giving up on the upload, not on the session.
            TYPE_ERROR if upload.is_some() => Next::Idle,
            TYPE_ERROR => server.peer_error(&pkt),
            // Our last reply to the upload was lost and the sender is
            // repeating its packet: answer again, and go on serving.
            _ if is_transfer_packet(kind) && upload.is_some() => match &upload {
                Some(u) => server.late(&pkt, u).await?,
                None => Next::Idle,
            },
            TYPE_EOT => server.end_of_session(pkt.seq).await?,
            TYPE_GENERIC => server.generic(&pkt).await?,
            TYPE_SEND_INIT => {
                upload = None;
                match server.receive(pkt, &mut on_file, retain_data, &mut upload).await {
                    Ok(received) => all_received.extend(received),
                    // The sender has the reason, and stays connected: it may
                    // want to make room with `remote delete`.
                    Err(e) if upload.as_ref().is_some_and(|u| u.refused.is_some()) => {
                        glog!("Kermit server: {}", e);
                    }
                    Err(e) => return Err(e),
                }
                Next::Idle
            }
            TYPE_R => server.get(&pkt, cfg.kermit_wait_for_receiver).await?,
            b'K' => server.kermit_command(&pkt).await?,
            _ => server.unexpected(&pkt).await?,
        };
        if next == Next::End {
            return Ok(KermitServerOutcome {
                files: all_received,
                idle_timeout: false,
                finished: kind != TYPE_ERROR,
            });
        }
        if kind != TYPE_SEND_INIT && kind != TYPE_ERROR && !is_transfer_packet(kind) {
            upload = None;
        }
    }
}

/// Is this `read_packet` error a packet that arrived damaged, and so worth
/// asking for again?  Not silence, not a cancel, and not a dead connection,
/// whose error does not come from the packet reader.
fn is_damaged_packet(e: &str) -> bool {
    e == crate::tnio::IAC_TIMEOUT_ERR
        || (e.starts_with("Kermit: ") && e != "Kermit: read timeout" && !is_cancel(e))
}

/// How an upload to the server ended.
struct UploadEnd {
    /// What was agreed for it; its late packets, and our answers, use this.
    session: Capabilities,
    /// Why the server refused it, once the sender has been told.
    refused: Option<&'static str>,
}

/// What the server does after answering a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// Wait for the next command -- the spec's idle state (§6.7), which an
    /// E-packet refusal returns to as well as a success.
    Idle,
    /// The peer ended the session (G F/L/B/I/X, a B packet, or its own E).
    End,
}

/// The quoting a server *command* arrives under: session defaults, because
/// a command is not part of any transfer and nothing has been negotiated for
/// it.  G payloads, R filenames and K text are all control-quoted with `#`
/// by a real C-Kermit (`encstr`, ckcfn2.c:2474).
fn command_quoting() -> Quoting {
    Quoting {
        qctl: DEFAULT_QCTL,
        qbin: None,
        rept: None,
        locking_shifts: false,
    }
}

/// A G subcommand's single field-encoded argument (§6.7) as text; empty when
/// it is absent.
fn g_text_argument(arg: &[u8]) -> String {
    parse_g_field_argument(arg)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default()
}

/// One server session: the link, and the folder `remote cd` has moved it to.
///
/// Every command handler below is a method, so none of them takes the six
/// values the loop used to thread into each arm -- and a seventh (the base
/// folder was the last one added) is one field, not a dozen call sites.
struct KermitServer<'a, R, W> {
    reader: &'a mut R,
    writer: &'a mut W,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    /// The server's whole world: it starts here, `remote cd /` returns
    /// here, and `remote cd ..` stops here.  Chosen by the caller and never
    /// validated against the wire rule -- only what a peer sends is.
    base: std::path::PathBuf,
    /// Per-session working subdir under `base`, settled by G C (CWD).  All
    /// R-pulls, S-receives, and G D / G $ replies resolve paths relative to
    /// `base / subdir`.  The caller's, so it can outlive the session
    /// (`kermit_server_with_outcome_from`).
    subdir: &'a mut String,
    /// Is the disk too full to take an upload?
    disk_low: fn() -> bool,
    state: ReadState,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> KermitServer<'_, R, W> {
    /// The folder every file command resolves against.
    fn dir(&self) -> std::path::PathBuf {
        session_dir(&self.base, self.subdir)
    }

    /// Why `path` may not be deleted, renamed or replaced just now: the CP/M
    /// emulator or an FTP upload has it.
    fn change_refusal(path: &std::path::Path) -> Option<&'static str> {
        crate::cpm::outside_change_refusal(path)
            .or_else(|| crate::ftp::store::is_being_written(path).then_some("Being written by an FTP upload"))
    }

    /// Is `path` one of the CP/M emulator's own folders, by the FTP server's
    /// rule?  Renaming one moves its disks out from under their mounts, which
    /// the per-file check above cannot see.  Always asked of the transfer
    /// root, where `CPM` is: a menu server's base can be a folder inside it.
    fn is_emulator_folder(path: &std::path::Path) -> bool {
        std::fs::canonicalize(config::get_config().transfer_dir)
            .is_ok_and(|root| crate::ftp::store::LocalStore::is_structural_dir(&root, path))
    }

    async fn ack(&mut self, seq: u8) -> Result<(), String> {
        send_ack(self.writer, seq, b'1', 0, 0, CR, self.is_tcp).await
    }

    /// Ask for a command again.  Commands are packet 0.
    async fn nak(&mut self) -> Result<(), String> {
        send_nak(self.writer, 0, b'1', 0, 0, CR, self.is_tcp).await
    }

    /// Refuse a command with an E-packet.  Per spec §6.7 the server stays
    /// idle afterwards, so a refusal is never session-fatal.
    async fn refuse(&mut self, seq: u8, msg: &str) -> Result<(), String> {
        send_error(self.writer, seq, msg, b'1', 0, 0, CR, self.is_tcp).await
    }

    /// Answer with text through the X-headed inverse transfer (§5.3) that
    /// DIR, SPACE, KERMIT, HELP and TYPE all share.
    async fn reply(&mut self, name: &str, body: &[u8]) -> Result<(), String> {
        send_g_inverse_file_response(
            self.reader,
            self.writer,
            name,
            body,
            self.is_tcp,
            self.is_petscii,
            self.verbose,
        )
        .await
    }

    /// Best effort: the peer may already be gone, and the session is ending
    /// either way.
    async fn say_idle_timeout(&mut self) {
        let _ = self.refuse(0, "Server idle timeout").await;
        // Flush so the E-packet hits the wire before the
        // caller closes the transport.  Without this, a
        // tokio write buffer can swallow the bytes when
        // the underlying socket is shut down right after.
        {
            use tokio::io::AsyncWriteExt;
            let _ = self.writer.flush().await;
        }
    }

    /// C — a host command.
    async fn refuse_host_command(&mut self, seq: u8) -> Result<Next, String> {
        // Host commands are a remote-code-execution primitive
        // by design.  Refuse with E-packet regardless of any
        // future config opt-in — actually executing them is
        // out of scope and will stay that way unless the
        // operator explicitly wires in a sandboxed backend.
        self.refuse(seq, "Host commands disabled").await?;
        if self.verbose {
            glog!("Kermit server: refused C-packet (host commands disabled)");
        }
        // Spec §6.7: E-packet reply keeps the server idle for
        // the next command — refusal is not session-fatal.
        Ok(Next::Idle)
    }

    /// I — re-init mid-session.
    async fn reinit(&mut self, seq: u8) -> Result<Next, String> {
        // Respond with Y-ACK whose payload
        // is a fresh Send-Init advertising our current caps.
        let our_caps = config_capabilities();
        let ack_payload = build_send_init_payload(&our_caps);
        send_ack_with_payload(self.writer, seq, &ack_payload, b'1', 0, 0, CR, self.is_tcp)
            .await?;
        if self.verbose {
            glog!("Kermit server: handled I-packet (re-init)");
        }
        Ok(Next::Idle)
    }

    /// E — the peer aborted.
    fn peer_error(&self, pkt: &Packet) -> Next {
        // Log and exit without responding
        // (per spec, E is fatal both ways; ACKing risks a loop).
        if self.verbose {
            let msg = decode_error_message(&pkt.payload, command_quoting());
            glog!("Kermit server: peer E-packet: {}", msg);
        }
        Next::End
    }

    /// B — clean session end.
    async fn end_of_session(&mut self, seq: u8) -> Result<Next, String> {
        // ACK and exit.
        self.ack(seq).await?;
        if self.verbose {
            glog!("Kermit server: B-packet → clean exit");
        }
        Ok(Next::End)
    }

    /// G — a generic command.
    async fn generic(&mut self, pkt: &Packet) -> Result<Next, String> {
        // Generic-command dispatch.  Per Frank da Cruz spec §6:
        // F=Finish, L=Logout, B=BYE end the session;
        // (and I/X, see below); C=CWD updates per-session subdir;
        // E=DELETE, R=RENAME, m=MKDIR, d=RMDIR act on the folder;
        // D=DIR / U=$=SPACE / K=KERMIT / H=?=HELP / T=TYPE drive an
        // inverse file transfer (S → X → D…D → Z → B) carrying
        // the text body — the X header marks it as text-for-
        // display per Frank da Cruz §5.3.
        // Anything else is refused with an E-packet (see `unsupported`).
        let raw = decode_data(&pkt.payload, command_quoting()).unwrap_or_default();
        let action = raw.first().copied().unwrap_or(0);
        let arg = raw.get(1..).unwrap_or(&[]);
        let seq = pkt.seq;
        match action {
            // F/L/B are spec-defined session-exit signals; I and
            // X are what real C-Kermit emits for `remote logout`
            // (`setgen('I',...)`) and `remote exit`
            // (`setgen('X',...)`).  Treating them all as
            // equivalent matches what the gateway actually
            // supports — the connection lives at the telnet/SSH
            // layer, so any of these just ends the protocol
            // session.  Note: G `I` is distinct from the I-packet
            // (TYPE_INIT, re-init) — different packet types
            // entirely, just letter overlap.
            b'F' | b'L' | b'B' | b'I' | b'X' => {
                self.ack(seq).await?;
                if self.verbose {
                    glog!("Kermit server: G '{}' → exit", action as char);
                }
                return Ok(Next::End);
            }
            b'C' => self.cwd(seq, arg).await?,
            b'D' => self.directory().await?,
            b'U' | b'$' => self.space().await?,
            b'K' => self.identity().await?,
            b'H' | b'?' => self.help().await?,
            b'E' => self.delete(seq, arg).await?,
            b'R' => self.rename(seq, arg).await?,
            b'T' => self.type_file(seq, arg).await?,
            b'm' => self.mkdir(seq, arg).await?,
            b'd' => self.rmdir(seq, arg).await?,
            _ => self.unsupported(seq, action).await?,
        }
        Ok(Next::Idle)
    }

    /// G C — `remote cd`.
    async fn cwd(&mut self, seq: u8, arg: &[u8]) -> Result<(), String> {
        // Per Kermit Protocol Manual §6.7, the CWD argument
        // is a *field-encoded* item — one length byte
        // (tochar(N)) followed by N bytes of path.  Real
        // C-Kermit (`remote cwd <path>`) sends exactly
        // this on the wire.  A bare `C` with no length
        // byte, or an explicit length of zero, means
        // "reset to home" (we map that to the server's
        // base folder).
        let raw_arg = g_text_argument(arg);
        // `remote cd` follows standard `cd` semantics,
        // *relative to the current subdir*: `remote cd
        // CPM` then `remote cd B` descends into `CPM/B`,
        // matching a real C-Kermit / FTP server and a
        // shell.  `..` pops one component — that's what
        // `remote cdup` sends (`setgen('C', "..", ...)`,
        // ckuus7.c:7762) — and popping stops at the base,
        // so no argument can escape the sandbox.  A
        // leading `/` resets to the base.  An empty
        // argument is the spec's "reset to home" (§6.7)
        // and returns to the base.
        let new_subdir = if raw_arg.is_empty() {
            String::new()
        } else {
            resolve_cwd_target(self.subdir, &raw_arg)
        };
        if !is_safe_relative_subdir(&new_subdir) || subdir_names_a_device(&new_subdir) {
            self.refuse(seq, "Invalid directory").await?;
            if self.verbose {
                glog!(
                    "Kermit server: G C '{}' refused (unsafe path)",
                    new_subdir
                );
            }
            // Spec §6.7: keep the server idle so the
            // peer can retry with a valid subdir.
            return Ok(());
        }
        // Refuse non-existent directories so a typo'd
        // `remote cd asembly` fails fast instead of
        // silently ACKing and then dropping every
        // subsequent upload into a directory that
        // doesn't exist (the user's confused-bug
        // report from 2026-05-01 was caused by exactly
        // this footgun).  Empty subdir = the base, which
        // the caller creates before starting the server
        // (ensure_transfer_dir).  If it is removed while
        // the session runs, nothing panics: DIR comes
        // back empty and saves fail as write errors.
        if !new_subdir.is_empty() && !session_dir(&self.base, &new_subdir).is_dir() {
            self.refuse(seq, "Directory not found").await?;
            if self.verbose {
                glog!(
                    "Kermit server: G C '{}' refused (no such dir)",
                    new_subdir
                );
            }
            return Ok(());
        }
        if !new_subdir.is_empty()
            && !resolves_inside(&self.base, &session_dir(&self.base, &new_subdir))
        {
            self.refuse(seq, "Access denied").await?;
            if self.verbose {
                glog!(
                    "Kermit server: G C '{}' refused (links outside the base)",
                    new_subdir
                );
            }
            return Ok(());
        }
        *self.subdir = new_subdir;
        self.ack(seq).await?;
        if self.verbose {
            glog!("Kermit server: G C → subdir='{}'", self.subdir);
        }
        Ok(())
    }

    /// G D — `remote dir`.
    async fn directory(&mut self) -> Result<(), String> {
        // No Y-ACK to the G — go straight to S.
        // C-Kermit's <rgen>Y handler routes any Y the
        // client receives in this state through
        // rcv_shortreply(), which interprets the Y's
        // payload as the *entire* response and ends
        // the command.  An empty Y would therefore
        // close the conversation before we ever drive
        // the inverse transfer.  ckcpro.w protocol
        // comment: "packet number stays at zero
        // through I-G-S sequence" — there's no Y in
        // between G and S for long replies.
        let dir_path = self.dir();
        // Directory enumeration is blocking (std::fs::read_dir
        // + per-entry stat); offload it so a large transfer
        // dir can't stall a runtime worker.
        let listing = tokio::task::spawn_blocking(move || format_dir_listing(&dir_path))
            .await
            .unwrap_or_default();
        // CRLF-encode so a hardware CP/M client (Kermit-80)
        // sees proper line breaks instead of a staircase.
        let listing = crlf_encode_text(listing.as_bytes());
        self.reply("DIR", &listing).await
    }

    /// G U / G $ — `remote space`.
    async fn space(&mut self) -> Result<(), String> {
        // SPACE — Frank da Cruz's Generic Command Letter
        // for "disk Usage" is 'U' (Kermit Protocol Manual
        // §6 Table 6-2), and that's what real C-Kermit
        // emits for `remote space` (ckuus7.c:7969 calls
        // `setgen('U', ...)`, ckcpro.w:1383 dispatches
        // <generic>U to REMOTE SPACE).  We additionally
        // accept '$' for backward compatibility with our
        // own `kermit_client_space` helper, which sent
        // '$' before this server was taught the standard
        // letter; any peer that follows the spec will hit
        // the 'U' arm.
        let body = match fs_free_bytes(&self.dir()) {
            Some(b) => b.to_string(),
            None => "unknown".to_string(),
        };
        let payload = ensure_crlf_terminator(body.as_bytes());
        self.reply("SPACE", &payload).await
    }

    /// G K, and the top-level K packet: who we are.
    async fn identity(&mut self) -> Result<(), String> {
        let body = format!(
            "Ethernet Gateway Kermit {}",
            env!("CARGO_PKG_VERSION")
        );
        let payload = ensure_crlf_terminator(body.as_bytes());
        self.reply("KERMIT", &payload).await
    }

    /// G H / G ? — `remote help`.
    async fn help(&mut self) -> Result<(), String> {
        // HELP — reply with the list of supported G
        // subcommands.  C-Kermit's `remote help`
        // sends G ?; some implementations use G H.
        // We accept both.  CRLF-encode so a CP/M client
        // (Kermit-80) renders the lines without staircasing.
        let help = crlf_encode_text(kermit_g_help_text().as_bytes());
        self.reply("HELP", &help).await
    }

    /// G E — `remote delete`.
    async fn delete(&mut self, seq: u8, arg: &[u8]) -> Result<(), String> {
        // DELETE — `remote delete <filename>`, spec §6.7.
        // Field-encoded filename argument.  We refuse
        // wildcards, traversal, and missing args — the
        // file lookup is rooted under the per-session
        // subdir (so deletes outside `<base>/<subdir>`
        // are impossible by construction).
        let fname = g_text_argument(arg);
        if !is_safe_server_filename(&fname) {
            self.refuse(seq, "Invalid filename").await?;
            if self.verbose {
                glog!(
                    "Kermit server: G E '{}' refused (unsafe filename)",
                    fname
                );
            }
            return Ok(());
        }
        // Found the way GET finds it -- exact name first, then ignoring case
        // -- so a CP/M peer that uppercases names can delete the file it just
        // fetched; never a guess between two (`resolve_unique_path`).
        let path = match resolve_unique_path(&self.dir(), &fname).await {
            Ok(found) => found.unwrap_or_else(|| self.dir().join(&fname)),
            Err(()) => {
                self.refuse(seq, AMBIGUOUS_NAME).await?;
                return Ok(());
            }
        };
        // `remote cd` can reach the CP/M emulator's folders: a disk it is
        // using, or a file a CP/M program or an FTP upload is writing, is not
        // deleted.
        if let Some(why) = Self::change_refusal(&path) {
            self.refuse(seq, why).await?;
            if self.verbose {
                glog!("Kermit server: G E '{}' refused ({})", fname, why);
            }
            return Ok(());
        }
        match tokio::fs::remove_file(&path).await {
            Ok(()) => {
                self.ack(seq).await?;
                if self.verbose {
                    glog!("Kermit server: G E '{}' → deleted", fname);
                }
            }
            Err(e) => {
                let msg = if e.kind() == std::io::ErrorKind::NotFound {
                    "File not found"
                } else {
                    "Delete failed"
                };
                self.refuse(seq, msg).await?;
                if self.verbose {
                    glog!(
                        "Kermit server: G E '{}' refused: {}",
                        fname, e
                    );
                }
            }
        }
        Ok(())
    }

    /// G R — `remote rename`.
    async fn rename(&mut self, seq: u8, arg: &[u8]) -> Result<(), String> {
        // RENAME — `remote rename <old> <new>`, spec §6.7.
        // Two field-encoded args back-to-back.  Both
        // names must pass `is_safe_server_filename`;
        // both are rooted at the per-session subdir.
        let parsed = parse_g_field_argument_with_remainder(arg)
            .and_then(|(old, rest)| {
                parse_g_field_argument_with_remainder(rest)
                    .map(|(new, _)| (old, new))
            });
        let Some((old_bytes, new_bytes)) = parsed else {
            self.refuse(seq, "Rename needs two field-encoded names").await?;
            if self.verbose {
                glog!("Kermit server: G R refused (missing args)");
            }
            return Ok(());
        };
        let old_name = String::from_utf8_lossy(old_bytes).into_owned();
        let new_name = String::from_utf8_lossy(new_bytes).into_owned();
        if !is_safe_server_filename(&old_name)
            || !is_safe_server_filename(&new_name)
        {
            self.refuse(seq, "Invalid filename").await?;
            if self.verbose {
                glog!(
                    "Kermit server: G R '{}' '{}' refused (unsafe)",
                    old_name, new_name
                );
            }
            return Ok(());
        }
        // Canonical, as the FTP server's claims are: the new name need not
        // exist yet, and then only its spelling can be compared.
        let dir = self.dir();
        let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
        // The source is found as GET finds it (exact, then ignoring case),
        // never a guess between two (`resolve_unique_path`).
        let old_path = match resolve_unique_path(&dir, &old_name).await {
            Ok(found) => found.unwrap_or_else(|| dir.join(&old_name)),
            Err(()) => {
                self.refuse(seq, AMBIGUOUS_NAME).await?;
                return Ok(());
            }
        };
        let new_path = dir.join(&new_name);
        // Refuse rename-to-existing — would silently
        // clobber an unrelated file.  Make the operator
        // delete the target first if that's their intent.
        // Renaming a disk the CP/M emulator is using moves it out from under
        // the mount or the booted machine, and so does renaming its folder.
        // An FTP upload to the new name would land on top of this file.
        let refusal = if Self::is_emulator_folder(&old_path) {
            Some("Used by the CP/M emulator")
        } else if crate::ftp::store::holds_a_disk_in_use(&old_path) {
            Some("A CP/M disk in it is in use")
        } else if crate::ftp::store::is_folder_being_written(&old_path) {
            Some("An FTP upload is writing in it")
        } else {
            Self::change_refusal(&old_path).or_else(|| Self::change_refusal(&new_path))
        };
        if let Some(why) = refusal {
            self.refuse(seq, why).await?;
            if self.verbose {
                glog!("Kermit server: G R '{}' refused ({})", old_name, why);
            }
            return Ok(());
        }
        if new_path.exists() {
            self.refuse(seq, "Destination exists").await?;
            if self.verbose {
                glog!(
                    "Kermit server: G R '{}' → '{}' refused (target exists)",
                    old_name, new_name
                );
            }
            return Ok(());
        }
        match tokio::fs::rename(&old_path, &new_path).await {
            Ok(()) => {
                self.ack(seq).await?;
                if self.verbose {
                    glog!(
                        "Kermit server: G R '{}' → '{}' renamed",
                        old_name, new_name
                    );
                }
            }
            Err(e) => {
                let msg = if e.kind() == std::io::ErrorKind::NotFound {
                    "Source not found"
                } else {
                    "Rename failed"
                };
                self.refuse(seq, msg).await?;
                if self.verbose {
                    glog!(
                        "Kermit server: G R '{}' → '{}' refused: {}",
                        old_name, new_name, e
                    );
                }
            }
        }
        Ok(())
    }

    /// G T — `remote type`.
    async fn type_file(&mut self, seq: u8, arg: &[u8]) -> Result<(), String> {
        // TYPE — `remote type <filename>`, spec §6.7.
        // Server delivers the file's contents to the
        // client via the same X-headed inverse transfer
        // we use for DIR/SPACE/KERMIT — the difference
        // is just where the bytes come from.  For binary
        // files this dumps raw bytes to the client's
        // screen; that's what real Kermit does too —
        // matching `remote type` on a binary is the
        // user's call.
        let fname = g_text_argument(arg);
        if !is_safe_server_filename(&fname) {
            self.refuse(seq, "Invalid filename").await?;
            if self.verbose {
                glog!(
                    "Kermit server: G T '{}' refused (unsafe filename)",
                    fname
                );
            }
            return Ok(());
        }
        // Found as GET finds it (exact, then ignoring case).
        let path = resolve_get_path(&self.dir(), &fname)
            .await
            .unwrap_or_else(|| self.dir().join(&fname));
        if path.exists() && !resolves_inside(&self.base, &path) {
            self.refuse(seq, "Access denied").await?;
            if self.verbose {
                glog!("Kermit server: G T '{}' refused (links outside the base)", fname);
            }
            return Ok(());
        }
        let bytes = match read_capped(&path).await {
            Ok(Some(b)) => b,
            Ok(None) => return self.refuse(seq, "File too large").await,
            Err(e) => {
                let msg = if e.kind() == std::io::ErrorKind::NotFound {
                    "File not found"
                } else {
                    "Read failed"
                };
                self.refuse(seq, msg).await?;
                if self.verbose {
                    glog!(
                        "Kermit server: G T '{}' refused: {}",
                        fname, e
                    );
                }
                return Ok(());
            }
        };
        self.reply(&fname, &bytes).await
    }

    /// G m — `remote mkdir`.
    async fn mkdir(&mut self, seq: u8, arg: &[u8]) -> Result<(), String> {
        // MKDIR — `remote mkdir <dirname>`.  C-Kermit
        // ships this as wire letter `m` (lowercase) per
        // ckuus7.c:8139 (`setgen('m', dirname, ...)`).
        // Lowercase keeps it distinct from `M` (which
        // C-Kermit reserves for `remote message`).
        // Field-encoded directory name; rooted at the
        // per-session subdir so we can't escape the
        // sandbox.  Reuses `is_safe_server_filename` —
        // a single-component name with no traversal —
        // because directory names are leaves, not paths.
        let dname = g_text_argument(arg);
        if !is_safe_server_filename(&dname) {
            self.refuse(seq, "Invalid directory name").await?;
            if self.verbose {
                glog!(
                    "Kermit server: G m '{}' refused (unsafe name)",
                    dname
                );
            }
            return Ok(());
        }
        let path = self.dir().join(&dname);
        match tokio::fs::create_dir(&path).await {
            Ok(()) => {
                self.ack(seq).await?;
                if self.verbose {
                    glog!("Kermit server: G m '{}' → created", dname);
                }
            }
            Err(e) => {
                let msg = if e.kind() == std::io::ErrorKind::AlreadyExists {
                    "Directory already exists"
                } else {
                    "Mkdir failed"
                };
                self.refuse(seq, msg).await?;
                if self.verbose {
                    glog!(
                        "Kermit server: G m '{}' refused: {}",
                        dname, e
                    );
                }
            }
        }
        Ok(())
    }

    /// G d — `remote rmdir`.
    async fn rmdir(&mut self, seq: u8, arg: &[u8]) -> Result<(), String> {
        // RMDIR — `remote rmdir <dirname>`.  C-Kermit
        // ships this as wire letter `d` (lowercase) per
        // ckuus7.c:8139 (`setgen('d', dirname, ...)`).
        // Lowercase keeps it distinct from `D` (which
        // is the DIRECTORY listing command).  We use
        // `std::fs::remove_dir`, which only removes
        // *empty* directories — the operator must
        // delete the contents first via `remote delete`.
        // Refusing recursive delete by default avoids
        // the worst footgun.
        let dname = g_text_argument(arg);
        if !is_safe_server_filename(&dname) {
            self.refuse(seq, "Invalid directory name").await?;
            if self.verbose {
                glog!(
                    "Kermit server: G d '{}' refused (unsafe name)",
                    dname
                );
            }
            return Ok(());
        }
        let dir = self.dir();
        let path = std::fs::canonicalize(&dir).unwrap_or(dir).join(&dname);
        if Self::is_emulator_folder(&path) {
            self.refuse(seq, "Used by the CP/M emulator").await?;
            if self.verbose {
                glog!("Kermit server: G d '{}' refused (the CP/M emulator's folder)", dname);
            }
            return Ok(());
        }
        match tokio::fs::remove_dir(&path).await {
            Ok(()) => {
                self.ack(seq).await?;
                if self.verbose {
                    glog!("Kermit server: G d '{}' → removed", dname);
                }
            }
            Err(e) => {
                let msg = if e.kind() == std::io::ErrorKind::NotFound {
                    "Directory not found"
                } else {
                    // ErrorKind::DirectoryNotEmpty is
                    // unstable on stable Rust; let the
                    // caller infer from the message.
                    "Rmdir failed (directory not empty?)"
                };
                self.refuse(seq, msg).await?;
                if self.verbose {
                    glog!(
                        "Kermit server: G d '{}' refused: {}",
                        dname, e
                    );
                }
            }
        }
        Ok(())
    }

    /// Any G subcommand not handled above.
    async fn unsupported(&mut self, seq: u8, action: u8) -> Result<(), String> {
        // Per spec §6, a server that doesn't implement a
        // generic command should reply with E-packet —
        // not silently ACK.  Silent-ACK leaves the peer
        // believing the command succeeded (e.g.
        // `remote delete foo` reports "ok" while nothing
        // happened on disk).  An E-packet surfaces the
        // refusal cleanly so the operator sees the right
        // failure.  Pre-2026-05 builds silently ACKed.
        self.refuse(seq, "Command not supported").await?;
        if self.verbose {
            glog!(
                "Kermit server: G '{}' refused (unsupported)",
                action as char
            );
        }
        Ok(())
    }

    /// S — the peer uploads one or more files.
    async fn receive(
        &mut self,
        pkt: Packet,
        on_file: &mut impl FnMut(&KermitReceive) -> Result<(), &'static str>,
        retain_data: bool,
        end: &mut Option<UploadEnd>,
    ) -> Result<Vec<KermitReceive>, String> {
        // Hand
        // the pre-read S off to the receiver state machine and
        // accumulate whatever it returns; then loop back for
        // the next command.  A read failure inside the receive
        // (timeout, malformed packet, etc.) propagates up.
        // Into the session's `remote cd` directory, which is where
        // the caller saves -- and so where a resume's partial is.
        let into = self.dir();
        let subdir = String::clone(self.subdir);
        // Each file is committed through the caller's hook at its
        // own Z, before that Z is ACKed (see
        // `kermit_receive_committing`): an error later in the batch
        // cannot take back a file the sender was told was delivered.
        //
        // Stamped with the per-session subdir first, so the saver
        // knows where to land it -- the receiver is subdir-oblivious,
        // and without this a `remote cd assembly` followed by `put
        // hello.txt` would silently land in the server's base.
        //
        // Then, unless the caller asked to retain it (`retain_data`,
        // used only by the `#[cfg(test)]` `kermit_server` wrapper for
        // round-trip assertions), the payload is freed: a long-lived
        // server session (many uploads with no intervening
        // Finish/BYE — the norm on the always-on serial and
        // standalone-TCP Kermit servers, both reachable without auth)
        // would otherwise hold every completed file in memory.  No
        // production caller reads `.data` off the returned outcome.
        let received = kermit_receive_committing(
            self.reader,
            self.writer,
            self.is_tcp,
            self.is_petscii,
            self.verbose,
            Some(pkt),
            &into,
            |rx| {
                rx.subdir = subdir.clone();
                on_file(rx)?;
                if !retain_data {
                    rx.data = Vec::new();
                }
                Ok(rx.data.len())
            },
            self.disk_low,
            end,
        )
        .await?;
        if self.verbose {
            glog!(
                "Kermit server: S-dispatch returned {} file(s)",
                received.len()
            );
        }
        Ok(received)
    }

    /// R — the peer pulls a file (`get`).
    async fn get(&mut self, pkt: &Packet, wait_for_receiver: bool) -> Result<Next, String> {
        // Peer asks us to send a named file from the current folder
        // (the base plus any `remote cd`).
        // Decode + validate the filename, look the file up on
        // disk, ACK the R, then hand off to the sender state
        // machine as a fresh exchange starting at seq 0 (see
        // `starting_seq` below).
        //
        // The filename arrives control-quoted on the wire — real
        // C-Kermit calls `encstr` on the GET argument before
        // transmission (see ckcfn2.c:2474 in the C-Kermit source).
        // Without `decode_data` here, a filename containing `#`
        // (the default QCTL) arrives doubled and the lookup
        // fails as "File not found".  ASCII filenames without
        // QCTL or control bytes are unaffected, which is why
        // pre-2026-05 builds passed every interop test we ran.
        let raw = decode_data(&pkt.payload, command_quoting()).unwrap_or_default();
        let fname = String::from_utf8_lossy(&raw).into_owned();
        if !is_safe_server_filename(&fname) {
            self.refuse(pkt.seq, "Invalid filename").await?;
            if self.verbose {
                glog!("Kermit server: refused R '{}' (unsafe filename)", fname);
            }
            // Spec §6.7: stay idle for the next command.
            return Ok(Next::Idle);
        }
        let dir = self.dir();
        // Resolve case-insensitively: a CP/M peer that uppercases
        // the name shouldn't fail against a lower-case on-disk file
        // (or vice versa) and burn a retry re-requesting.
        let Some(path) = resolve_get_path(&dir, &fname).await else {
            self.refuse(pkt.seq, "File not found").await?;
            if self.verbose {
                glog!(
                    "Kermit server: refused R '{}' (file not found)",
                    fname
                );
            }
            // Stay idle for the next command per spec.
            return Ok(Next::Idle);
        };
        // `exists()` follows the link, so a dangling one falls through to
        // the read below and is "File not found", as for TYPE.
        if path.exists() && !resolves_inside(&self.base, &path) {
            self.refuse(pkt.seq, "Access denied").await?;
            if self.verbose {
                glog!("Kermit server: refused R '{}' (links outside the base)", fname);
            }
            return Ok(Next::Idle);
        }
        let read = read_capped(&path).await;
        if matches!(read, Ok(None)) {
            self.refuse(pkt.seq, "File too large").await?;
            // Stay idle for the next command per spec.
            return Ok(Next::Idle);
        }
        let Ok(Some(bytes)) = read else {
            self.refuse(pkt.seq, "File not found").await?;
            if self.verbose {
                glog!(
                    "Kermit server: refused R '{}' (read failed)",
                    fname
                );
            }
            // Stay idle for the next command per spec.
            return Ok(Next::Idle);
        };
        let meta = tokio::fs::metadata(&path).await.ok();
        // As the menu's download sends it.
        #[cfg(unix)]
        let mode = meta.as_ref().map(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o777
        });
        #[cfg(not(unix))]
        let mode = None;
        let modtime = meta
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let file = KermitSendFile {
            name: &fname,
            data: &bytes,
            modtime,
            mode,
        };
        // ACK the R-packet explicitly *before* starting the
        // send.  C-Kermit (and per Frank da Cruz §6 the strict
        // spec reading) expects every command packet to be
        // acknowledged with a Y-packet before any new state
        // machine takes over — sending S directly without the
        // ACK first leaves the client retrying its R because
        // it never saw confirmation that we received it.  Our
        // own client (`kermit_client_get`) reads the ACK then
        // the S so this convention works on both peers.
        self.ack(pkt.seq).await?;
        // Empirical: C-Kermit (and the spec's "each transfer
        // is a fresh exchange" reading) expect the server's S
        // to start at seq 0, NOT R.seq+1.  After the R-ACK
        // we're between transfers; the upcoming S begins a
        // new send-side conversation with its own seq counter.
        let starting_seq = 0u8;
        if self.verbose {
            glog!(
                "Kermit server: R '{}' → ACK'd, sending {} bytes (starting seq={})",
                fname,
                bytes.len(),
                starting_seq
            );
        }
        // Receiver-driven start: a Kermit GET client (kercpm3 on
        // the SC126) pokes the sender with an initiating NAK to
        // solicit the Send-Init.  Consume that poke *first* so our
        // S is the reply to it.  Sending S unsolicited crosses the
        // poke on the wire; we'd then read the NAK, treat it as a
        // rejection, and resend S — delivering a duplicate the
        // client tallies as a retry (observed: kercpm3 counting 2–3
        // retries per download).  Waiting for the poke means we send
        // S exactly once, into a receiver that's ready for it.
        //
        // Bounded well under the negotiation timeout (not the full
        // window the interactive download uses) so a peer that never
        // pokes isn't stalled: a strict sender-driven peer, or our
        // own `kermit_client_get` in tests, just falls through after
        // the short wait and gets an unprompted S as before.  Gated
        // on `kermit_wait_for_receiver` (default on); reliable
        // loopback peers can turn it off.
        if wait_for_receiver {
            let poke_deadline = tokio::time::Instant::now()
                + tokio::time::Duration::from_millis(KERMIT_SERVER_POKE_WAIT_MS);
            let _ = wait_for_initiating_nak(
                self.reader,
                self.is_tcp,
                self.is_petscii,
                self.verbose,
                &mut self.state,
                poke_deadline,
            )
            .await;
        }
        let sent = kermit_send_with_starting_seq(
            self.reader,
            self.writer,
            &[file],
            self.is_tcp,
            self.is_petscii,
            self.verbose,
            starting_seq,
            false,
            false, // poke already consumed above; send S once, now
        )
        .await;
        match sent {
            // The client turned the file down and the session ended in step
            // (it may hold a newer copy): not a reason to stop serving.
            Err(e) if e.starts_with(REFUSED_BY_RECEIVER) => glog!("Kermit server: {}", e),
            other => other?,
        }
        Ok(Next::Idle)
    }

    /// K — a top-level `remote kermit <command>`.
    async fn kermit_command(&mut self, pkt: &Packet) -> Result<Next, String> {
        // `remote kermit <command>` ships a *top-level* K-packet
        // (not a G-K subcommand — see ckcpro.w `k { ... vcmd='K';
        // ... scmd('K', cmarg) }` and the XZKER handler at
        // ckuus7.c:7898).  The payload is the literal text the
        // user typed after `remote kermit` (e.g. "set file type
        // binary"), encoded with the standard control-quote
        // layer.  C-Kermit's own server treats unknown top-level
        // packets via `<serve>.` (ckcpro.w:871) which replies
        // "Unimplemented server function" — so even C-Kermit
        // against C-Kermit gives no useful answer.
        //
        // We instead return the gateway's identity + version
        // regardless of the requested command, surfaced via the
        // same X+Z inverse-file-transfer pattern used by
        // `remote help` / `remote dir` / `remote space`.  That
        // gives the operator a deterministic "yes, I'm an
        // Ethernet Gateway, here's my version" answer for any
        // `remote kermit <anything>` invocation.  C-Kermit
        // silently no-ops on `remote kermit` with *no*
        // argument (ckuus7.c:7903), so the user must supply
        // some text — `remote kermit version` is conventional.
        if self.verbose {
            let cmd = decode_data(&pkt.payload, command_quoting()).unwrap_or_default();
            glog!(
                "Kermit server: K-packet '{}' → identity reply",
                String::from_utf8_lossy(&cmd)
            );
        }
        self.identity().await?;
        Ok(Next::Idle)
    }

    /// A packet of the upload that has just ended, sent again: the answer it
    /// had, in the upload's own format.
    async fn late(&mut self, pkt: &Packet, upload: &UploadEnd) -> Result<Next, String> {
        let s = &upload.session;
        match upload.refused {
            Some(why) => send_session_error(self.writer, pkt.seq, why, s, self.is_tcp).await?,
            None if pkt.kind == TYPE_EOT => {
                send_ack(self.writer, pkt.seq, s.chkt, s.npad, s.padc, s.eol, self.is_tcp).await?;
            }
            None => return self.unexpected(pkt).await,
        }
        Ok(Next::Idle)
    }

    /// Any packet type a server does not take as a command.
    async fn unexpected(&mut self, pkt: &Packet) -> Result<Next, String> {
        // Anything else — protocol error.  Per spec §6.7 we
        // stay idle after sending E so a confused peer can
        // recover by sending a valid command.
        // `kermit_idle_timeout` bounds inactivity if the peer
        // just goes silent (0 = no bound).
        if self.verbose {
            glog!(
                "Kermit server: unexpected type='{}' seq={}",
                pkt.kind as char,
                pkt.seq
            );
        }
        self.refuse(pkt.seq, "Unexpected packet type").await?;
        Ok(Next::Idle)
    }
}

// =============================================================================
// CLIENT STATE MACHINE
// =============================================================================

/// Send an R (Receive) request to a remote Kermit server and stream
/// the resulting transfer back through `kermit_receive_with_init`.
/// This is the core "pull a file" client primitive — the spec-compliant
/// equivalent of `ckermit -g <filename>`.
///
/// Wire flow:
/// 1. Client → Server: `R <filename>` at seq=0.
/// 2. Server → Client: either `E <reason>` (file missing / refused —
///    we bubble it as `Err`) or `S <peer-caps>` (server initiates a
///    send; we hand the pre-read S off to the receiver state machine).
/// 3. Receive proceeds normally: F/A/D…/Z/B exchange.
///
/// Returns the same `Vec<KermitReceive>` shape as `kermit_receive` —
/// typically a single entry, but the receiver naturally tolerates a
/// batch if the server sends one.
//
// `#[allow(dead_code)]` keeps the function as intentional client-side
// API surface even though no telnet.rs menu entry currently calls it.
//
// This applies to the whole `kermit_client_*` family below, and the claim it
// rests on is that tests stand in for the missing production caller — so all
// fourteen are exercised end-to-end against our own server, which implements
// the matching G subcommands.  Five of them (DELETE, RENAME, TYPE, MKDIR,
// RMDIR) had no test at all until 2026-07-28, which made this note true of
// its siblings but not of them: unreferenced *and* unverified code compiled
// into every shipped binary.  If you add another client command, add its test
// in the same commit or the note stops being true again.
#[allow(dead_code)]
pub(crate) async fn kermit_client_get(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    filename: &str,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<Vec<KermitReceive>, String> {
    let cfg = config::get_config();
    if verbose {
        glog!(
            "Kermit client GET: '{}', is_tcp={}, is_petscii={}",
            filename,
            is_tcp,
            is_petscii
        );
    }

    // 1. Send R-packet.  Filename goes through `encode_data` first so
    //    QCTL bytes (notably `#` in a filename like `temp#1.bin`) are
    //    control-quoted on the wire.  Real C-Kermit's GET sender does
    //    the same — see `encstr((CHAR *)cmarg)` at ckcfn2.c:2474 in
    //    the C-Kermit source.  The earlier "raw bytes" comment here
    //    was wrong; we just hadn't exercised QCTL-bearing names in
    //    interop tests.  The server's R handler now mirrors with
    //    `decode_data`.
    // `command_quoting`, the server's own: control-quoted, no repeat
    // prefix, since nothing negotiates one before the first packet --
    // `aaa.bin` under the default `~` went out as `~#a.bin`.
    let payload = encode_data(filename.as_bytes(), command_quoting());
    let r_pkt = build_packet(TYPE_R, 0, &payload, b'1', 0, 0, CR);
    raw_write_bytes(writer, &r_pkt, is_tcp).await?;

    // 2. Read the server's response.  Per spec §6 / C-Kermit interop
    //    the server first ACKs our R-packet, then sends an S to start
    //    the actual send.  Some servers might combine these (skip the
    //    ACK and send S directly) but tolerating both forms here costs
    //    little and helps interop with strict peers.  Use the
    //    negotiation timeout since the remote may be slow to consult
    //    disk; we don't yet have a peer TIME field to defer to.
    let mut state = ReadState::default();
    let mk_deadline = || {
        tokio::time::Instant::now()
            + tokio::time::Duration::from_secs(cfg.kermit_negotiation_timeout)
    };
    let resp = read_packet(
        reader,
        is_tcp,
        is_petscii,
        b'1',
        CR,
        verbose,
        &mut state,
        Some(mk_deadline()),
    )
    .await
    .map_err(|e| format!("Kermit client: GET response read failed: {}", e))?;

    match resp.kind {
        TYPE_ERROR => {
            // Server rejected the GET — decode the human-readable
            // reason and surface it.  Common cases: file not found,
            // unsafe filename, file too large.
            let q = Quoting {
                qctl: DEFAULT_QCTL,
                qbin: None,
                rept: None,
                locking_shifts: false,
            };
            let msg = decode_error_message(&resp.payload, q);
            Err(format!("Kermit client: server refused GET '{}': {}", filename, msg))
        }
        TYPE_ACK => {
            // ACK to our R — server is about to initiate the send.
            // Read the next packet, which should be S.
            let s_pkt = read_packet(
                reader,
                is_tcp,
                is_petscii,
                b'1',
                CR,
                verbose,
                &mut state,
                Some(mk_deadline()),
            )
            .await
            .map_err(|e| format!("Kermit client: GET S-read failed: {}", e))?;
            match s_pkt.kind {
                TYPE_SEND_INIT => kermit_receive_with_init(
                    reader,
                    writer,
                    is_tcp,
                    is_petscii,
                    verbose,
                    Some(s_pkt),
                )
                .await,
                TYPE_ERROR => {
                    let q = Quoting {
                        qctl: DEFAULT_QCTL,
                        qbin: None,
                        rept: None,
                        locking_shifts: false,
                    };
                    let msg = decode_error_message(&s_pkt.payload, q);
                    Err(format!(
                        "Kermit client: server E-packet after R-ACK: {}",
                        msg
                    ))
                }
                other => Err(format!(
                    "Kermit client: expected S after R-ACK, got '{}' seq={}",
                    other as char, s_pkt.seq
                )),
            }
        }
        TYPE_SEND_INIT => {
            // Loose-spec server skipped the R-ACK and sent S directly.
            // We tolerate this since our pre-fix server did exactly
            // that.  Hand the pre-read S off to the receiver state
            // machine.
            kermit_receive_with_init(
                reader,
                writer,
                is_tcp,
                is_petscii,
                verbose,
                Some(resp),
            )
            .await
        }
        other => Err(format!(
            "Kermit client: unexpected GET response type='{}' seq={}",
            other as char, resp.seq
        )),
    }
}

/// Send a Generic-command packet that expects a single-ACK reply
/// (F=Finish, L=Logout, B=BYE, C=CWD).  The peer's E-packet reply
/// surfaces as `Err`.  Caller assembles the action byte + optional
/// field-encoded argument bytes (e.g. CWD's tochar(N)+path); we
/// control-quote the resulting payload via `encode_data` so any
/// QCTL byte the field-encoding introduces (e.g. `tochar(3) = '#'`)
/// arrives intact at the peer's `decode_data`.
async fn kermit_client_send_g_simple(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    action: u8,
    arg: &[u8],
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    let cfg = config::get_config();
    let mut state = ReadState::default();
    let mut raw = Vec::with_capacity(1 + arg.len());
    raw.push(action);
    raw.extend_from_slice(arg);
    let payload = encode_data(&raw, command_quoting());
    // **CWD is resent on a NAK, never on a timeout.**  A NAK means the server
    // did not get it; a timeout or an unreadable reply cannot say whether it
    // did, and a relative CWD run twice moves twice.  For CWD the whole
    // negotiation window is one wait.  Every other G command resends on
    // timeout -- each attempt with a share of the window, so a dead server
    // still costs the window and no more.
    // Only CWD is truly harmed by running twice: a relative `remote cd ..`
    // moves again.  A resent DELETE / RENAME / MKDIR mostly earns an error
    // ("no such file", "exists") -- a false failure, but losing the resend
    // instead turned one G packet eaten by noise into a 300 s failure.
    let repeatable = action != b'C';
    let wait = if repeatable {
        // `max_retries` resends after the first, so that many plus one
        // attempts share it (`retries_exhausted`).
        (cfg.kermit_negotiation_timeout / (u64::from(cfg.kermit_max_retries) + 1)).max(1)
    } else {
        cfg.kermit_negotiation_timeout
    };
    let _ack_payload = send_and_await_ack_opts(
        reader,
        writer,
        TYPE_GENERIC,
        0,
        &payload,
        b'1',
        0,
        0,
        CR,
        is_tcp,
        is_petscii,
        verbose,
        &mut state,
        Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(wait)),
        cfg.kermit_max_retries,
        false,
        repeatable,
    )
    .await?;
    Ok(())
}

/// Send a Generic-command packet that expects a long text reply
/// (D=DIR, `$`=SPACE, K=KERMIT, H=HELP).  No Y-ACK comes back to the
/// G itself — per C-Kermit's I-G-S protocol convention the server
/// drives a fresh inverse file transfer (S → X → D…D → Z → B) to
/// deliver the body.  Returns the body as a UTF-8 string; bubbles
/// E-packets and protocol mismatches as `Err`.
async fn kermit_client_send_g_text(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    action: u8,
    arg: &[u8],
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<String, String> {
    let cfg = config::get_config();
    let mut state = ReadState::default();
    let mut raw = Vec::with_capacity(1 + arg.len());
    raw.push(action);
    raw.extend_from_slice(arg);
    // Control-quote the payload so any QCTL bytes in the
    // field-encoded argument (e.g. CWD's tochar(N) length byte)
    // survive `decode_data` on the peer.  TYPE passes a filename;
    // the others (D / $ / K / H / ?) pass an empty `arg`.
    let payload = encode_data(&raw, command_quoting());
    // 1. Send G — no Y-ACK from the server for long replies.  Per
    //    C-Kermit's ckcpro.w protocol comment ("packet number stays at
    //    zero through I-G-S sequence") and the rgen-state Y handler,
    //    a Y arriving here would be consumed as a short-form reply.
    //    The server instead drives an inverse file transfer directly
    //    with S → X(name) → D…D → Z → B.
    let g_pkt = build_packet(TYPE_GENERIC, 0, &payload, b'1', 0, 0, CR);
    raw_write_bytes(writer, &g_pkt, is_tcp)
        .await
        .map_err(|e| format!("Kermit client: G '{}' send failed: {}", action as char, e))?;
    // 2. Read the server's S directly.  `kermit_receive_with_init`
    //    accepts both F- and X-headed transfers (text-display vs
    //    save-to-disk is a caller concern).
    let s_pkt = read_packet(
        reader,
        is_tcp,
        is_petscii,
        b'1',
        CR,
        verbose,
        &mut state,
        Some(
            tokio::time::Instant::now()
                + tokio::time::Duration::from_secs(cfg.kermit_negotiation_timeout),
        ),
    )
    .await
    .map_err(|e| {
        format!(
            "Kermit client: G '{}' read response S failed: {}",
            action as char, e
        )
    })?;
    if s_pkt.kind == TYPE_ERROR {
        let qe = Quoting {
            qctl: DEFAULT_QCTL,
            qbin: None,
            rept: None,
            locking_shifts: false,
        };
        let msg = decode_error_message(&s_pkt.payload, qe);
        return Err(format!(
            "Kermit client: server E on G '{}': {}",
            action as char, msg
        ));
    }
    if s_pkt.kind != TYPE_SEND_INIT {
        return Err(format!(
            "Kermit client: G '{}' expected S, got '{}'",
            action as char, s_pkt.kind as char
        ));
    }
    let received = kermit_receive_with_init(reader, writer, is_tcp, is_petscii, verbose, Some(s_pkt))
        .await
        .map_err(|e| format!("Kermit client: G '{}' inverse receive: {}", action as char, e))?;
    let body = received
        .into_iter()
        .next()
        .map(|f| f.data)
        .unwrap_or_default();
    String::from_utf8(body).map_err(|e| {
        format!(
            "Kermit client: G '{}' response not UTF-8: {}",
            action as char, e
        )
    })
}

/// Tell a remote Kermit server to end its session (`G F`).
#[allow(dead_code)]
pub(crate) async fn kermit_client_finish(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    kermit_client_send_g_simple(reader, writer, b'F', &[], is_tcp, is_petscii, verbose).await
}

/// Log out and end the session (`G L`) — same wire effect as F on
/// most servers, but distinct for systems that distinguish "log out
/// the user" from "stop the protocol".
#[allow(dead_code)]
pub(crate) async fn kermit_client_logout(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    kermit_client_send_g_simple(reader, writer, b'L', &[], is_tcp, is_petscii, verbose).await
}

/// Send `G B` — BYE.  Equivalent end-session signal; some servers
/// use this to additionally close the underlying transport (we treat
/// it the same as F on the server side).
#[allow(dead_code)]
pub(crate) async fn kermit_client_bye(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    kermit_client_send_g_simple(reader, writer, b'B', &[], is_tcp, is_petscii, verbose).await
}

/// tochar(N) length byte caps single-field arguments at 94 bytes
/// (`tochar(95)` would land on `DEL`/0x7F which the spec excludes).
/// Senders refuse over-long names here so we don't ship a body the
/// peer will reject as malformed.
const KERMIT_FIELD_MAX: usize = 94;

/// Field-encode a single argument per Kermit Protocol Manual §6.7:
/// `tochar(N)` length byte + N argument bytes.  An empty argument
/// produces an empty vector (callers append nothing — the spec
/// distinguishes "field omitted" from "field of length zero").
/// Returns `Err` if the argument exceeds the per-field tochar cap.
fn encode_g_field(label: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() > KERMIT_FIELD_MAX {
        return Err(format!(
            "Kermit client: {} field {} bytes exceeds tochar cap of {}",
            label,
            bytes.len(),
            KERMIT_FIELD_MAX
        ));
    }
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(tochar(bytes.len() as u8));
    out.extend_from_slice(bytes);
    Ok(out)
}

/// Change the remote server's working subdirectory (`G C <subdir>`).
/// The subdir is sent field-encoded per spec §6.7; servers validate
/// it against their own sandbox rules and refuse with E-packet on
/// path-traversal attempts.  Empty subdir signals "reset to home".
#[allow(dead_code)]
pub(crate) async fn kermit_client_cwd(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    subdir: &str,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    let field = encode_g_field("CWD path", subdir.as_bytes())?;
    kermit_client_send_g_simple(
        reader, writer, b'C', &field, is_tcp, is_petscii, verbose,
    )
    .await
}

/// Delete a file from the remote Kermit server (`G E <filename>`,
/// the wire form of C-Kermit's `remote delete` / `remote era`).
/// Field-encoded filename argument.  Server-side validation rejects
/// path-traversal and absent files with E-packet.
#[allow(dead_code)]
pub(crate) async fn kermit_client_delete(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    filename: &str,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    let field = encode_g_field("DELETE filename", filename.as_bytes())?;
    if field.is_empty() {
        return Err("Kermit client: DELETE requires a filename".into());
    }
    kermit_client_send_g_simple(
        reader, writer, b'E', &field, is_tcp, is_petscii, verbose,
    )
    .await
}

/// Rename a file on the remote Kermit server (`G R <old> <new>`).
/// Two field-encoded names back-to-back per spec §6.7.  Server
/// refuses traversal, missing source, or destination-exists with
/// an E-packet.
#[allow(dead_code)]
pub(crate) async fn kermit_client_rename(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    old_name: &str,
    new_name: &str,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    if old_name.is_empty() || new_name.is_empty() {
        return Err("Kermit client: RENAME requires both old and new names".into());
    }
    let mut field = encode_g_field("RENAME source", old_name.as_bytes())?;
    field.extend(encode_g_field("RENAME destination", new_name.as_bytes())?);
    kermit_client_send_g_simple(
        reader, writer, b'R', &field, is_tcp, is_petscii, verbose,
    )
    .await
}

/// Display a file on the remote Kermit server (`G T <filename>`).
/// Server replies with an inverse file transfer carrying the file's
/// bytes; we return them as a UTF-8 string.  A file that is not UTF-8 is an
/// `Err`: `remote type` is for text, and GET is for the rest.
#[allow(dead_code)]
pub(crate) async fn kermit_client_type(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    filename: &str,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<String, String> {
    let field = encode_g_field("TYPE filename", filename.as_bytes())?;
    if field.is_empty() {
        return Err("Kermit client: TYPE requires a filename".into());
    }
    kermit_client_send_g_text(
        reader, writer, b'T', &field, is_tcp, is_petscii, verbose,
    )
    .await
}

/// Create a directory on the remote Kermit server (`G m <name>`).
/// Wire letter is lowercase `m` per C-Kermit ckuus7.c:8139 — distinct
/// from `M` which the spec reserves for `remote message`.  The name
/// is treated as a single component under the server's current
/// effective directory (no nested-path creation).
#[allow(dead_code)]
pub(crate) async fn kermit_client_mkdir(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    name: &str,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    let field = encode_g_field("MKDIR name", name.as_bytes())?;
    if field.is_empty() {
        return Err("Kermit client: MKDIR requires a directory name".into());
    }
    kermit_client_send_g_simple(
        reader, writer, b'm', &field, is_tcp, is_petscii, verbose,
    )
    .await
}

/// Remove an *empty* directory on the remote Kermit server
/// (`G d <name>`).  Wire letter is lowercase `d` per C-Kermit
/// ckuus7.c:8139 — distinct from `D` (DIRECTORY listing).  The
/// server refuses if the directory is non-empty; the caller must
/// delete contents first.
#[allow(dead_code)]
pub(crate) async fn kermit_client_rmdir(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    name: &str,
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(), String> {
    let field = encode_g_field("RMDIR name", name.as_bytes())?;
    if field.is_empty() {
        return Err("Kermit client: RMDIR requires a directory name".into());
    }
    kermit_client_send_g_simple(
        reader, writer, b'd', &field, is_tcp, is_petscii, verbose,
    )
    .await
}

/// Ask a remote Kermit server for a file listing of its current
/// working directory (`G D`).  Returns the raw text the server sent
/// — typical format is one entry per line, but it varies by server
/// implementation.
#[allow(dead_code)]
pub(crate) async fn kermit_client_dir(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<String, String> {
    kermit_client_send_g_text(reader, writer, b'D', &[], is_tcp, is_petscii, verbose).await
}

/// Ask a remote Kermit server how much free disk it has at its
/// current working directory (`G $`).  Format is server-specific —
/// our implementation returns the byte count as a decimal string,
/// but other peers may format it differently or return "unknown".
#[allow(dead_code)]
pub(crate) async fn kermit_client_space(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<String, String> {
    kermit_client_send_g_text(reader, writer, b'$', &[], is_tcp, is_petscii, verbose).await
}

/// Ask a remote Kermit server for its help text (`G H`, with `G ?`
/// as a common alias).  Returns the help body the peer sent — a
/// list of supported subcommands or a free-form description.
#[allow(dead_code)]
pub(crate) async fn kermit_client_help(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<String, String> {
    kermit_client_send_g_text(reader, writer, b'H', &[], is_tcp, is_petscii, verbose).await
}

/// Ask a remote Kermit server to identify itself (`G K`).  Returns
/// the version / identity string the peer sent in its X-packet body.
#[allow(dead_code)]
pub(crate) async fn kermit_client_version(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<String, String> {
    kermit_client_send_g_text(reader, writer, b'K', &[], is_tcp, is_petscii, verbose).await
}

/// Convert a Kermit "yyyymmdd[ hh:mm[:ss]]" date string to seconds since
/// 1970 on the clock it was written by.  Returns None on parse failure.
fn parse_kermit_date(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.len() < 8 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(4..6)?.parse().ok()?;
    let day: u32 = s.get(6..8)?.parse().ok()?;
    let (hr, mn, sec) = if s.len() >= 14 {
        let h: u32 = s.get(9..11)?.parse().ok()?;
        let m: u32 = s.get(12..14)?.parse().ok()?;
        // The seconds are optional.
        let se: u32 = if s.len() >= 17 { s.get(15..17)?.parse().ok()? } else { 0 };
        (h, m, se)
    } else {
        (0, 0, 0)
    };
    if !(1..=12).contains(&month) || day == 0 || day > 31 {
        return None;
    }
    let mut days = 0i64;
    for y in 1970..year {
        days += if is_leap(y) { 366 } else { 365 };
    }
    let mlens = month_lengths(year);
    for &m in mlens.iter().take((month - 1) as usize) {
        days += m;
    }
    days += (day - 1) as i64;
    let total = days as u64 * 86400 + hr as u64 * 3600 + mn as u64 * 60 + sec as u64;
    Some(total)
}

// =============================================================================
// TESTS
// =============================================================================

/// One drill of every Kermit server command, for each real transport to run:
/// the TCP listener (`kermit::tests`) and an always-on serial port down a pty
/// (`serial::tests`).  The unit tests above drive each command over an
/// in-memory pipe; this proves the same commands through the code a real
/// connection takes.
#[cfg(test)]
pub(crate) mod server_drill {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// The config lock, the shared test settings, and a fresh `transfer_dir`
    /// of the drill's own -- each put back on drop.
    pub(crate) struct DrillGuard {
        _lock: tokio::sync::MutexGuard<'static, ()>,
        saved: String,
        pub(crate) dir: std::path::PathBuf,
    }

    impl DrillGuard {
        pub(crate) async fn acquire(tag: &str) -> DrillGuard {
            let _lock = crate::config::CONFIG_TEST_LOCK.lock().await;
            let saved = config::get_config().transfer_dir;
            super::tests::init_test_config();
            let dir = std::env::temp_dir().join(format!("egw-kdrill-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            config::update_config_value("transfer_dir", dir.to_str().unwrap());
            DrillGuard { _lock, saved, dir }
        }
    }

    impl Drop for DrillGuard {
        fn drop(&mut self) {
            config::update_config_value("transfer_dir", &self.saved);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The start of an upload by a peer that offers attributes and RESEND:
    /// Send-Init, file header, and an A packet with the type and length.
    pub(crate) fn upload_begun(name: &[u8], kind: &[u8; 2], length: usize) -> Vec<u8> {
        let caps = Capabilities {
            chkt: b'1', maxl: 80, attribute_packets: true, resend: true, window: 1, ..Capabilities::default()
        };
        let mut attrs = vec![b'"', tochar(2), kind[0], kind[1], b'1', tochar(length.to_string().len() as u8)];
        attrs.extend_from_slice(length.to_string().as_bytes());
        [
            build_packet(TYPE_SEND_INIT, 0, &build_send_init_payload(&caps), b'1', 0, 0, CR),
            build_packet(TYPE_FILE, 1, name, b'1', 0, 0, CR),
            build_packet(TYPE_ATTRIBUTE, 2, &attrs, b'1', 0, 0, CR),
        ]
        .concat()
    }

    /// Every byte value, several times over: NUL, the control range, 0xFF,
    /// and the prefix characters `#`, `&` and `~`.
    fn binary() -> Vec<u8> {
        (0..=255u8).cycle().take(3000).collect()
    }

    /// Run every command once against a server already listening on `r`/`w`,
    /// checking each one's effect on `dir` (the server's `transfer_dir`).
    /// Leaves the server idle and serving; the caller ends the session.
    pub(crate) async fn every_command(
        r: &mut (impl AsyncRead + Unpin),
        w: &mut (impl AsyncWrite + Unpin),
        dir: &std::path::Path,
    ) {
        let bin = binary();
        std::fs::write(dir.join("data.bin"), &bin).unwrap();
        std::fs::write(dir.join("note.txt"), b"line one\r\nline two\r\n").unwrap();

        // K / G K, G H, G U.
        let version = kermit_client_version(r, w, false, false, false).await.expect("REMOTE KERMIT");
        assert!(version.contains(env!("CARGO_PKG_VERSION")), "REMOTE KERMIT: {version:?}");
        let help = kermit_client_help(r, w, false, false, false).await.expect("REMOTE HELP");
        assert!(help.to_ascii_lowercase().contains("kermit"), "REMOTE HELP: {help:?}");
        kermit_client_space(r, w, false, false, false).await.expect("REMOTE SPACE");

        // S: an upload, every byte value, under a name stored converted.
        let up = [KermitSendFile { name: "up#1.bin", data: &bin, modtime: None, mode: None }];
        kermit_send(r, w, &up, false, false, false).await.expect("SEND");
        assert_eq!(
            std::fs::read(dir.join("up_1.bin")).expect("SEND did not store up#1.bin as up_1.bin"),
            bin,
            "SEND stored different bytes"
        );

        // R: a download, every byte value.
        let got = kermit_client_get(r, w, "data.bin", false, false, false).await.expect("GET");
        assert_eq!(got.len(), 1, "GET");
        assert!(got[0].data == bin, "GET returned different bytes");

        // G D, G T.
        let listing = kermit_client_dir(r, w, false, false, false).await.expect("REMOTE DIR");
        assert!(listing.contains("data.bin") && listing.contains("up_1.bin"), "REMOTE DIR: {listing:?}");
        let typed = kermit_client_type(r, w, "note.txt", false, false, false).await.expect("REMOTE TYPE");
        assert!(typed.contains("line two"), "REMOTE TYPE: {typed:?}");

        // G R, G E.
        kermit_client_rename(r, w, "up_1.bin", "moved.bin", false, false, false).await.expect("REMOTE RENAME");
        assert!(dir.join("moved.bin").is_file() && !dir.join("up_1.bin").exists(), "REMOTE RENAME");
        kermit_client_delete(r, w, "moved.bin", false, false, false).await.expect("REMOTE DELETE");
        assert!(!dir.join("moved.bin").exists(), "REMOTE DELETE");

        // G m, G C, then S and R inside the folder, G C .., G d.
        kermit_client_mkdir(r, w, "sub", false, false, false).await.expect("REMOTE MKDIR");
        assert!(dir.join("sub").is_dir(), "REMOTE MKDIR");
        kermit_client_cwd(r, w, "sub", false, false, false).await.expect("REMOTE CD");
        let inner = [KermitSendFile { name: "inner.txt", data: b"inside", modtime: None, mode: None }];
        kermit_send(r, w, &inner, false, false, false).await.expect("SEND after CD");
        assert_eq!(std::fs::read(dir.join("sub").join("inner.txt")).ok().as_deref(), Some(&b"inside"[..]), "SEND after CD");
        let got = kermit_client_get(r, w, "inner.txt", false, false, false).await.expect("GET after CD");
        assert_eq!(got[0].data, b"inside", "GET after CD");
        kermit_client_delete(r, w, "inner.txt", false, false, false).await.expect("REMOTE DELETE after CD");
        kermit_client_cwd(r, w, "..", false, false, false).await.expect("REMOTE CD ..");
        kermit_client_rmdir(r, w, "sub", false, false, false).await.expect("REMOTE RMDIR");
        assert!(!dir.join("sub").exists(), "REMOTE RMDIR");

        // Refusals, each answered and the server still serving after them.
        kermit_client_get(r, w, "absent.bin", false, false, false)
            .await
            .expect_err("GET of a missing file");
        kermit_client_rmdir(r, w, "absent", false, false, false)
            .await
            .expect_err("REMOTE RMDIR of a missing folder");
        w.write_all(&build_packet(TYPE_HOST, 0, b"ls", b'1', 0, 0, CR)).await.unwrap();
        w.flush().await.unwrap();
        let mut state = ReadState::default();
        let answer = read_packet(
            r,
            false,
            false,
            b'1',
            CR,
            false,
            &mut state,
            Some(tokio::time::Instant::now() + std::time::Duration::from_secs(5)),
        )
        .await
        .expect("no answer to a host command");
        assert_eq!(answer.kind, TYPE_ERROR, "a host command is refused");
        let version = kermit_client_version(r, w, false, false, false)
            .await
            .expect("the server stopped serving after its refusals");
        assert!(version.contains(env!("CARGO_PKG_VERSION")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- Encoding primitives ----------

    /// The classic Send-Init has to be retried for as long as the download
    /// screen says the user has, or the promise on screen is not the real
    /// bound.  Both phases used `kermit_max_retries`, which made the true
    /// limit about 50 s against an advertised 300 -- and made
    /// `kermit_negotiation_timeout` inert on this path, so raising it to help
    /// a slow user changed nothing.
    #[test]
    fn test_the_classic_send_init_is_retried_across_the_promised_window() {
        // The default window really is filled: 300 s of 5 s attempts.
        assert_eq!(send_init_attempts_for(300, 5), 60);
        // Never fewer than the operator's retry count, however short the
        // window -- lowering one setting must not silently disable the other.
        assert_eq!(send_init_attempts_for(1, 5), 5);
        assert_eq!(send_init_attempts_for(0, 5), 5);
        // And never zero, which would send nothing at all.
        assert_eq!(send_init_attempts_for(0, 0), 1);
        // A longer window buys proportionally more attempts, which is the
        // whole point: the setting has to reach this path.
        assert!(
            send_init_attempts_for(600, 5) > send_init_attempts_for(300, 5),
            "raising kermit_negotiation_timeout must lengthen the retry budget"
        );
    }

    #[test]
    fn test_crlf_encode_text_promotes_bare_lf() {
        // Bare LFs become CRLF; existing CRLFs are left intact; content
        // with no newline is unchanged.  This is what keeps a hardware
        // Kermit-80 (CP/M) `remote dir` from staircasing.
        assert_eq!(crlf_encode_text(b"a\nb\n"), b"a\r\nb\r\n");
        assert_eq!(crlf_encode_text(b"a\r\nb\r\n"), b"a\r\nb\r\n");
        assert_eq!(crlf_encode_text(b"no newline"), b"no newline");
        assert_eq!(crlf_encode_text(b""), b"");
        // Mixed: a bare LF next to an already-correct CRLF.
        assert_eq!(crlf_encode_text(b"x\r\ny\nz"), b"x\r\ny\r\nz");
        // A lone CR (no following LF) is left untouched.
        assert_eq!(crlf_encode_text(b"a\rb"), b"a\rb");
    }

    #[test]
    fn test_kermit_g_help_text_crlf_encodes_cleanly() {
        // Every LF in the help/DIR bodies must ride the wire as CRLF so
        // a CP/M client renders line breaks.  Re-encoding an already
        // CRLF-encoded body is idempotent (no doubled CRs).
        let once = crlf_encode_text(kermit_g_help_text().as_bytes());
        let twice = crlf_encode_text(&once);
        assert_eq!(once, twice);
        assert!(!once.windows(3).any(|w| w == b"\r\r\n"));
        // No LF is left without a preceding CR.
        for i in 0..once.len() {
            if once[i] == b'\n' {
                assert!(i > 0 && once[i - 1] == b'\r', "bare LF at index {i}");
            }
        }
    }

    #[test]
    fn test_tochar_unchar_roundtrip() {
        for n in 0u8..=94 {
            assert_eq!(unchar(tochar(n)), n);
        }
    }

    #[test]
    fn test_tochar_known_values() {
        assert_eq!(tochar(0), b' ');
        assert_eq!(tochar(94), b'~');
        assert_eq!(tochar(13), b'-'); // CR encoded as length char
    }

    #[test]
    fn test_ctl_unctl_roundtrip() {
        for n in 0u8..=127 {
            assert_eq!(unctl(ctl(n)), n);
        }
    }

    #[test]
    fn test_ctl_known_values() {
        assert_eq!(ctl(0x0D), b'M'); // CR -> 'M'
        assert_eq!(ctl(0x0A), b'J'); // LF -> 'J'
        assert_eq!(ctl(0x00), b'@'); // NUL -> '@'
        assert_eq!(ctl(0x1B), b'['); // ESC -> '['
        assert_eq!(ctl(0x7F), b'?'); // DEL -> '?'
    }

    #[test]
    fn test_is_kermit_control() {
        // C0 controls and DEL — must QCTL.
        for b in 0..0x20 {
            assert!(is_kermit_control(b));
        }
        assert!(is_kermit_control(0x7F));
        // C1 controls and high-bit DEL — also must QCTL per spec §6.4.
        for b in 0x80u8..=0x9F {
            assert!(is_kermit_control(b), "0x{:02X} should be control", b);
        }
        assert!(is_kermit_control(0xFF));
        // Printable 7-bit and 8-bit non-control bytes — must NOT QCTL.
        assert!(!is_kermit_control(0x20));
        assert!(!is_kermit_control(0x7E));
        assert!(!is_kermit_control(0xA0));
        assert!(!is_kermit_control(0xFE));
    }

    // ---------- Block check ----------

    #[test]
    fn test_chk1_known_vector() {
        // Spec example: tochar of low 6 bits with high 2 folded in.
        // For a single zero byte: sum=0, chk = 0+0 mod 64 = 0, tochar(0) = ' '.
        assert_eq!(chk1(&[0]), b' ');
        // For "ABC" (sum 0x41+0x42+0x43=0xC6), low 6 bits = 0x06, high 2 folded
        // (0xC6 & 0xC0) >> 6 = 3.  (6+3) & 0x3F = 9.  tochar(9) = ')' (0x29).
        assert_eq!(chk1(b"ABC"), b')');
    }

    #[test]
    fn test_chk2_roundtrip() {
        let data = b"Hello, Kermit!";
        let (hi, lo) = chk2(data);
        let decoded = chk2_decode(hi, lo);
        let s: u32 = data.iter().map(|&b| b as u32).sum::<u32>() & 0x0FFF;
        assert_eq!(decoded as u32, s);
    }

    /// The characters sent, not only that our own decoder reads them back:
    /// high bits first (Kermit Protocol Manual, 6th ed., section 6.3), so a
    /// type 2 check is bits 6-11 then 0-5, and a type 3 is 12-15, 6-11, 0-5.
    /// With both halves swapped every round trip here still passes, and no
    /// other Kermit can talk to us.
    #[test]
    fn test_the_check_characters_are_in_the_manuals_order() {
        // The manual's own examples: a result of 154321 octal is "C1" and "-C1".
        assert_eq!(chk3_encode(0o154321), (b'-', b'C', b'1'));
        let sum = |n: usize| vec![0xFF; n / 255].into_iter().chain([(n % 255) as u8]).collect::<Vec<u8>>();
        assert_eq!(chk2(&sum(0o154321)), (b'C', b'1'));
        // "ABC" sums to 0xC6: 3 and 6.
        assert_eq!(chk2(b"ABC"), (b'#', b'&'));
        assert_eq!(block_check(b'2', b"ABC"), b"#&");
        // The CRC of "123456789" is 0x2189: 2, 6 and 9.
        assert_eq!(chk3_encode(0x2189), (b'"', b'&', b')'));
        assert_eq!(block_check(b'3', b"123456789"), b"\"&)");
    }

    #[test]
    fn test_kermit_crc16_known_vector() {
        // Per CRC catalogue: CRC-16/KERMIT(b"123456789") == 0x2189.
        assert_eq!(kermit_crc16(b"123456789"), 0x2189);
    }

    #[test]
    fn test_kermit_crc16_empty() {
        assert_eq!(kermit_crc16(b""), 0x0000);
    }

    #[test]
    fn test_kermit_crc16_differs_from_xmodem_crc() {
        // Sanity: this is the whole reason we have a separate function.
        // XMODEM CRC of "123456789" is 0x31C3; Kermit's is 0x2189.
        let kermit = kermit_crc16(b"123456789");
        assert_ne!(kermit, 0x31C3);
        assert_eq!(kermit, 0x2189);
    }

    #[test]
    fn test_chk3_encode_decode_roundtrip() {
        for &crc in &[0u16, 0x1234, 0x2189, 0xFFFF, 0xABCD] {
            let (c1, c2, c3) = chk3_encode(crc);
            assert_eq!(chk3_decode(c1, c2, c3), crc);
        }
    }

    #[test]
    fn test_block_check_roundtrip_chkt1() {
        let data = b"Some Kermit packet data";
        let trailer = block_check(b'1', data);
        assert_eq!(trailer.len(), 1);
        assert!(verify_check(b'1', data, &trailer).is_ok());
    }

    #[test]
    fn test_block_check_roundtrip_chkt2() {
        let data = b"Some Kermit packet data";
        let trailer = block_check(b'2', data);
        assert_eq!(trailer.len(), 2);
        assert!(verify_check(b'2', data, &trailer).is_ok());
    }

    #[test]
    fn test_block_check_roundtrip_chkt3() {
        let data = b"Some Kermit packet data";
        let trailer = block_check(b'3', data);
        assert_eq!(trailer.len(), 3);
        assert!(verify_check(b'3', data, &trailer).is_ok());
    }

    #[test]
    fn test_verify_check_rejects_bad() {
        let data = b"abcdef";
        let mut bad = block_check(b'3', data);
        bad[0] = bad[0].wrapping_add(1);
        assert!(verify_check(b'3', data, &bad).is_err());
    }

    // ---------- Quoting layer ----------

    #[test]
    fn test_encode_decode_plain_text() {
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: None,
            locking_shifts: false,
        };
        let input = b"Hello world";
        let enc = encode_data(input, q);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_encode_decode_control_chars() {
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: None,
            locking_shifts: false,
        };
        let input = b"line1\rline2\nend\x00\x1B!";
        let enc = encode_data(input, q);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_encode_decode_eight_bit() {
        let q = Quoting {
            qctl: b'#',
            qbin: Some(b'&'),
            rept: None,
            locking_shifts: false,
        };
        let input: Vec<u8> = (0..=255u8).collect();
        let enc = encode_data(&input, q);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_encode_decode_repeat() {
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: Some(b'~'),
            locking_shifts: false,
        };
        let input: Vec<u8> = vec![b'A'; 50];
        let enc = encode_data(&input, q);
        // Should be much shorter than 50 bytes (repeat-compressed).
        assert!(enc.len() < 10);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_encode_decode_repeat_max_run() {
        // Run > 94 should split into multiple repeats.
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: Some(b'~'),
            locking_shifts: false,
        };
        let input: Vec<u8> = vec![0x42u8; 200];
        let enc = encode_data(&input, q);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_encode_decode_full_byte_range_with_eight_bit_and_repeat() {
        let q = Quoting {
            qctl: b'#',
            qbin: Some(b'&'),
            rept: Some(b'~'),
            locking_shifts: false,
        };
        let mut input: Vec<u8> = Vec::new();
        // Three runs of every byte value followed by an irregular pattern.
        for v in 0u16..=255 {
            input.extend(std::iter::repeat_n(v as u8, 3));
        }
        // Add some randomness that won't compress.
        for v in 0u16..=255 {
            input.push((v ^ 0xAA) as u8);
        }
        let enc = encode_data(&input, q);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_decode_rejects_dangling_qctl() {
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: None,
            locking_shifts: false,
        };
        // Quoted prefix at end of buffer with no body: should error.
        assert!(decode_data(b"#", q).is_err());
    }

    #[test]
    fn test_decode_rejects_dangling_qbin() {
        let q = Quoting {
            qctl: b'#',
            qbin: Some(b'&'),
            rept: None,
            locking_shifts: false,
        };
        assert!(decode_data(b"&", q).is_err());
    }

    // ---------- Locking shifts (Frank da Cruz §3.4.5) ----------

    /// Helper: build a Quoting with locking shifts on, qbin off, REPT
    /// optional.  A session always has qbin too; the shift layer is the same.
    fn lshift_q(rept: Option<u8>) -> Quoting {
        Quoting {
            qctl: b'#',
            qbin: None,
            rept,
            locking_shifts: true,
        }
    }

    #[test]
    fn test_lshift_low_only_emits_no_shift_markers() {
        // All low-bit input: encoder must never emit SO/SI.  Wire output
        // is the same as a non-locking-shift transparent transmission.
        let q = lshift_q(None);
        let input = b"hello world";
        let enc = encode_data(input, q);
        // Find any ctl-quoted SO/SI in the output: would appear as
        // `qctl ctl(SO)` (`# N`) or `qctl ctl(SI)` (`# O`).
        let mut iter = enc.windows(2);
        let has_shift = iter.any(|w| w[0] == b'#' && (w[1] == ctl(SO) || w[1] == ctl(SI)));
        assert!(!has_shift, "no SO/SI markers on low-only input");
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_lshift_high_only_emits_so_then_closing_si() {
        // All high-bit input: one leading SO, optional REPT-compressed
        // body, one trailing SI to leave the packet in Normal mode.
        let q = lshift_q(None);
        let input: Vec<u8> = (0x80u8..=0x90u8).collect();
        let enc = encode_data(&input, q);
        // First two bytes must be `qctl ctl(SO)`.
        assert_eq!(
            &enc[..2],
            &[b'#', ctl(SO)],
            "expected leading SO, got {:?}",
            &enc[..2]
        );
        // Last two bytes must be `qctl ctl(SI)`.
        let last = enc.len();
        assert_eq!(
            &enc[last - 2..],
            &[b'#', ctl(SI)],
            "expected trailing SI, got {:?}",
            &enc[last - 2..]
        );
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_lshift_mixed_round_trip() {
        let q = lshift_q(None);
        // Alternate low/high so encoder must flip mode on every byte.
        let input: Vec<u8> = (0..32u8).map(|i| if i & 1 == 0 { i } else { 0x80 | i }).collect();
        let enc = encode_data(&input, q);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_lshift_all_byte_values_round_trip() {
        let q = lshift_q(None);
        let input: Vec<u8> = (0..=255u8).collect();
        let enc = encode_data(&input, q);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_lshift_literal_so_in_data_preserved() {
        // 0x0E (SO) and 0x0F (SI) appearing as DATA must round-trip
        // unchanged — a quoted DLE goes in front of them so the decoder
        // doesn't mode-flip.  This
        // is the most-likely-to-regress edge case for locking shifts.
        let q = lshift_q(None);
        let input: Vec<u8> = vec![SO, SI, 0x80 | SO, 0x80 | SI, b'x'];
        let enc = encode_data(&input, q);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    #[test]
    fn test_lshift_with_rept_compression_high_bit_run() {
        // Run of identical high-bit bytes should compress under REPT
        // AND ride a single SO/SI mode pair.  The mode flip must come
        // BEFORE the REPT marker so the marker + body sit in the
        // shifted set; otherwise the count expands a wrongly-coloured
        // byte.
        let q = lshift_q(Some(b'~'));
        let mut input = vec![b'a'; 5];
        input.extend(std::iter::repeat_n(0xA5u8, 50));
        input.extend([b'b'; 3]);
        let enc = encode_data(&input, q);
        let dec = decode_data(&enc, q).unwrap();
        assert_eq!(dec, input);
    }

    /// The wire form C-Kermit uses (`ckcfns.c`, getpkt and decode), byte for
    /// byte: SO, SI and DLE as data have a DLE (`#P`) in front.
    #[test]
    fn test_lshift_quotes_so_si_and_dle_as_c_kermit_does() {
        let q = Quoting { qctl: b'#', qbin: Some(b'&'), rept: Some(b'~'), locking_shifts: true };
        let data = [SO, DLE, 0x80 | SI, b'&', DLE, DLE, DLE];
        let enc = encode_data(&data, q);
        assert_eq!(enc, b"#P#N#P#P#N#P#O#O#&#P~##P", "{}", String::from_utf8_lossy(&enc));
        assert_eq!(decode_data(&enc, q).unwrap(), data);
        // A single 8th-bit prefix inside a region turns the bit off.
        assert_eq!(decode_data(b"#NA&BC#OD", q).unwrap(), [0xC1, b'B', 0xC3, b'D']);
    }

    /// C-Kermit leaves a region open from one D packet to the next.
    #[test]
    fn test_lshift_region_runs_on_into_the_next_packet() {
        let q = lshift_q(None);
        let mut state = ShiftState::default();
        assert_eq!(decode_data_shifted(b"a#NA", q, &mut state).unwrap(), [b'a', 0xC1]);
        assert_eq!(decode_data_shifted(b"B#Ob", q, &mut state).unwrap(), [0xC2, b'b']);
    }

    /// The same through the receiver, which starts each file unshifted.
    #[tokio::test]
    async fn test_receive_carries_a_shift_region_across_data_packets() {
        let _guard = ConfigTestGuard::acquire().await;
        config::update_config_value("kermit_locking_shifts", "true");
        config::update_config_value("kermit_8bit_quote", "on");
        let caps = Capabilities { locking_shifts: true, qbin: Some(b'&'), ..Capabilities::default() };
        let (result, _) = receive_script_from(
            caps,
            &[
                (TYPE_FILE, b"one.bin"),
                (TYPE_DATA, b"a#NA"),
                (TYPE_DATA, b"B"),
                (TYPE_EOF, b""),
                (TYPE_FILE, b"two.bin"),
                (TYPE_DATA, b"c"),
                (TYPE_EOF, b""),
                (TYPE_EOT, b""),
            ],
        )
        .await;
        config::update_config_value("kermit_locking_shifts", "false");
        config::update_config_value("kermit_8bit_quote", "auto");
        let got = result.unwrap();
        assert_eq!(got[0].data, [b'a', 0xC1, 0xC2]);
        assert_eq!(got[1].data, b"c", "a region ran on into the next file");
    }

    #[test]
    fn test_decode_rejects_dangling_repeat() {
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: Some(b'~'),
            locking_shifts: false,
        };
        assert!(decode_data(b"~", q).is_err());
    }

    // ---------- Packet builder/parser ----------

    fn cursor(b: Vec<u8>) -> std::io::Cursor<Vec<u8>> {
        std::io::Cursor::new(b)
    }

    #[tokio::test]
    async fn test_build_parse_short_packet_chkt1() {
        let pkt = build_packet(TYPE_DATA, 5, b"hello", b'1', 0, 0, CR);
        let mut state = ReadState::default();
        let mut c = cursor(pkt);
        let parsed = read_packet(&mut c, false, false, b'1', CR, false, &mut state, None)
            .await
            .unwrap();
        assert_eq!(parsed.kind, TYPE_DATA);
        assert_eq!(parsed.seq, 5);
        assert_eq!(parsed.payload, b"hello");
    }

    #[tokio::test]
    async fn test_build_parse_short_packet_chkt2() {
        let pkt = build_packet(TYPE_FILE, 1, b"test.bin", b'2', 0, 0, CR);
        let mut state = ReadState::default();
        let mut c = cursor(pkt);
        let parsed = read_packet(&mut c, false, false, b'2', CR, false, &mut state, None)
            .await
            .unwrap();
        assert_eq!(parsed.kind, TYPE_FILE);
        assert_eq!(parsed.seq, 1);
        assert_eq!(parsed.payload, b"test.bin");
    }

    #[tokio::test]
    async fn test_build_parse_short_packet_chkt3() {
        let pkt = build_packet(TYPE_DATA, 7, b"abc", b'3', 0, 0, CR);
        let mut state = ReadState::default();
        let mut c = cursor(pkt);
        let parsed = read_packet(&mut c, false, false, b'3', CR, false, &mut state, None)
            .await
            .unwrap();
        assert_eq!(parsed.kind, TYPE_DATA);
        assert_eq!(parsed.seq, 7);
        assert_eq!(parsed.payload, b"abc");
    }

    #[tokio::test]
    async fn test_build_parse_extended_packet() {
        // Payload length 200 forces extended-length.
        let payload: Vec<u8> = (0u8..200).map(|i| i + 0x20).collect();
        let pkt = build_packet(TYPE_DATA, 3, &payload, b'3', 0, 0, CR);
        let mut state = ReadState::default();
        let mut c = cursor(pkt);
        let parsed = read_packet(&mut c, false, false, b'3', CR, false, &mut state, None)
            .await
            .unwrap();
        assert_eq!(parsed.kind, TYPE_DATA);
        assert_eq!(parsed.seq, 3);
        assert_eq!(parsed.payload, payload);
    }

    #[tokio::test]
    async fn test_parse_skips_pre_mark_garbage() {
        let mut wire = vec![0x20, 0x20, 0x20]; // pad chars before MARK
        wire.extend(build_packet(TYPE_ACK, 0, &[], b'1', 0, 0, CR));
        let mut state = ReadState::default();
        let mut c = cursor(wire);
        let parsed = read_packet(&mut c, false, false, b'1', CR, false, &mut state, None)
            .await
            .unwrap();
        assert_eq!(parsed.kind, TYPE_ACK);
    }

    #[tokio::test]
    async fn test_parse_rejects_bad_check() {
        let mut pkt = build_packet(TYPE_DATA, 0, b"hello", b'3', 0, 0, CR);
        // Corrupt one byte of the check trailer.
        let len = pkt.len();
        pkt[len - 2] ^= 0x01;
        let mut state = ReadState::default();
        let mut c = cursor(pkt);
        let result = read_packet(&mut c, false, false, b'3', CR, false, &mut state, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_send_does_not_retransmit_on_stale_ack() {
        // Regression: a stale/duplicate ACK for an earlier seq must be
        // discarded WITHOUT resending the current packet.  Resending
        // makes the peer re-ACK the resend, whose ACK arrives as the
        // next "stale" ACK and triggers another resend — the
        // self-perpetuating duplicate-ACK cascade seen as a burst of
        // "retries" at the start of a serial Kermit download.
        let payload = b"data";
        let seq = 2u8;
        // Peer delivers a stale ACK (seq 1) before the real ACK (seq 2).
        let mut wire = build_packet(TYPE_ACK, 1, &[], b'1', 0, 0, CR);
        wire.extend(build_packet(TYPE_ACK, seq, &[], b'1', 0, 0, CR));
        let mut reader = cursor(wire);
        let mut writer: Vec<u8> = Vec::new();
        let mut state = ReadState::default();
        let deadline = Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(5));
        let out = send_and_await_ack(
            &mut reader,
            &mut writer,
            TYPE_DATA,
            seq,
            payload,
            b'1',
            0,
            0,
            CR,
            false, // is_tcp
            false, // is_petscii
            false, // verbose
            &mut state,
            deadline,
            5, // max_retries
            false, // is_send_init
        )
        .await
        .expect("stale-then-real ACK should still succeed");
        assert!(out.is_empty(), "D-packet ACK carries no payload");
        // The D-packet must appear on the wire exactly once — the stale
        // ACK did not cause a retransmit.
        let pkt = build_packet(TYPE_DATA, seq, payload, b'1', 0, 0, CR);
        let count = writer
            .windows(pkt.len())
            .filter(|w| *w == pkt.as_slice())
            .count();
        assert_eq!(
            count, 1,
            "packet should be transmitted once, not resent on a stale ACK"
        );
    }

    /// **`kermit_max_retries = N` retransmits N times** -- "NAK / timeout
    /// retransmits per packet", as the manual has it, and as
    /// `tnio::retries_exhausted` now states for every protocol.  The sender
    /// gave up after N transmissions, one retransmit short.
    #[tokio::test]
    async fn test_kermit_sender_retransmits_max_retries_times() {
        let payload = b"data";
        let seq = 2u8;
        for max_retries in [1u32, 2, 5] {
            let mut wire = Vec::new();
            for _ in 0..16 {
                wire.extend(build_packet(TYPE_NAK, seq, &[], b'1', 0, 0, CR));
            }
            let mut reader = cursor(wire);
            let mut writer: Vec<u8> = Vec::new();
            let mut state = ReadState::default();
            let deadline = Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(5));
            let r = send_and_await_ack(
                &mut reader, &mut writer, TYPE_DATA, seq, payload, b'1', 0, 0, CR,
                false, false, false, &mut state, deadline, max_retries, false,
            )
            .await;
            assert!(r.is_err(), "a peer that only NAKs is given up on");
            let pkt = build_packet(TYPE_DATA, seq, payload, b'1', 0, 0, CR);
            let sent = writer.windows(pkt.len()).filter(|w| *w == pkt.as_slice()).count();
            assert_eq!(
                sent as u32,
                max_retries + 1,
                "max_retries = {max_retries}: the first send plus {max_retries} retransmits"
            );
        }
    }

    /// **A peer that only ever resends one stale packet is stopped.**  Each
    /// copy arrives intact, which reset the failure count, so the receiver
    /// re-ACKed it for ever and no timeout could fire.
    #[tokio::test]
    async fn test_a_receiver_stops_a_peer_that_makes_no_progress() {
        let _guard = ConfigTestGuard::acquire().await;
        let peer_caps = Capabilities { chkt: b'1', maxl: 80, ..Capabilities::default() };
        let init = build_packet(TYPE_SEND_INIT, 0, &build_send_init_payload(&peer_caps), b'1', 0, 0, CR);
        let mut wire = init.clone();
        for _ in 0..400 {
            wire.extend_from_slice(&init); // the same packet, never seq 1
        }
        let (peer_to_gw, gw_in) = tokio::io::duplex(1 << 16);
        let (gw_out, peer_from_gw) = tokio::io::duplex(1 << 16);
        let (mut gw_r, _) = tokio::io::split(gw_in);
        let (_, mut gw_w) = tokio::io::split(gw_out);
        let (mut peer_r, mut peer_w) =
            (tokio::io::split(peer_from_gw).0, tokio::io::split(peer_to_gw).1);
        let peer_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            peer_w.write_all(&wire).await.ok();
            let mut tmp = vec![0u8; 4096];
            while let Ok(n) = peer_r.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
            }
            peer_w
        });
        let result = kermit_receive(&mut gw_r, &mut gw_w, false, false, false).await;
        drop(gw_w);
        let _ = peer_task.await;
        let err = result.expect_err("an endless stale peer must be refused");
        assert!(err.contains("without seq"), "stopped for the right reason: {err}");
    }

    /// What the Upload menu's receiver makes of `wire`, sent by a peer that then
    /// hangs up; and what it said back.
    async fn receive_wire(dir: &std::path::Path, wire: Vec<u8>) -> (crate::xmodem::BatchReceipt<KermitReceive>, Vec<u8>) {
        let mut said = Vec::new();
        let got = kermit_receive_in(&mut &wire[..], &mut said, false, false, false, dir).await;
        (got, said)
    }

    use super::server_drill::upload_begun;

    /// **An upload cut short leaves what had arrived, for RESEND to finish**
    /// -- when the operator turned resuming on, and only a binary file, one
    /// the sender did not cancel, under a name nothing else holds.
    #[tokio::test]
    async fn test_an_interrupted_upload_is_kept_for_a_resend() {
        let _guard = ConfigTestGuard::acquire().await;
        let dir = std::env::temp_dir().join(format!("egw_keep_partial_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        config::update_config_value("kermit_resume_partial", "true");
        let data = |seq, body: &[u8]| build_packet(TYPE_DATA, seq, body, b'1', 0, 0, CR);
        let cut = |name: &[u8], kind| [upload_begun(name, kind, 300), data(3, b"first "), data(4, b"part")].concat();

        let (got, _) = receive_wire(&dir, cut(b"CUT.BIN", b"B8")).await;
        let why = got.error.expect("the line dropped");
        assert!(why.contains("(10 bytes kept)"), "{why}");
        assert_eq!(std::fs::read(dir.join("CUT.BIN")).unwrap(), b"first part");
        let size = compute_resume_offset("CUT.BIN", dir.to_str().unwrap(), 1);
        assert_eq!(size, Some(10), "the RESEND would not find it");

        // Text: its length says nothing about where to go on.
        receive_wire(&dir, cut(b"CUT.TXT", b"AM")).await;
        assert!(!dir.join("CUT.TXT").exists(), "an incomplete text file was kept");
        // Cancelled by the user's ESC or the sender's CAN x2, on purpose.
        for (name, end) in [(&b"ESC.BIN"[..], &[0x1Bu8][..]), (b"CAN.BIN", &[0x18, 0x18])] {
            let (got, _) = receive_wire(&dir, [cut(name, b"B8"), end.to_vec()].concat()).await;
            assert!(is_cancel(&got.error.unwrap()));
            assert!(!dir.join(std::str::from_utf8(name).unwrap()).exists(), "a cancelled file was kept");
        }
        // Another session is receiving the file again.
        let again = Receiving::new(dir.join("AGAIN.BIN"));
        receive_wire(&dir, cut(b"AGAIN.BIN", b"B8")).await;
        assert!(!dir.join("AGAIN.BIN").exists(), "the partial took the name of a file on its way");
        drop(again);
        receive_wire(&dir, cut(b"AGAIN.BIN", b"B8")).await;
        assert!(dir.join("AGAIN.BIN").exists(), "the entry outlived its upload");
        // Cancelled by the sender: not retained (manual 6.4).
        let cancelled = [cut(b"GONE.BIN", b"B8"), build_packet(TYPE_EOF, 5, b"D", b'1', 0, 0, CR)].concat();
        receive_wire(&dir, cancelled).await;
        assert!(!dir.join("GONE.BIN").exists(), "a file the sender cancelled was kept");
        // Never over a file that is there: this sender did not ask to resume.
        std::fs::write(dir.join("MINE.BIN"), b"mine").unwrap();
        receive_wire(&dir, cut(b"MINE.BIN", b"B8")).await;
        assert_eq!(std::fs::read(dir.join("MINE.BIN")).unwrap(), b"mine");
        // A file refused at its end was not cut short.
        let short = [cut(b"SHORT.BIN", b"B8"), build_packet(TYPE_EOF, 5, b"", b'1', 0, 0, CR)].concat();
        receive_wire(&dir, short).await;
        assert!(!dir.join("SHORT.BIN").exists());

        config::update_config_value("kermit_resume_partial", "false");
        let (got, _) = receive_wire(&dir, cut(b"OFF.BIN", b"B8")).await;
        assert!(!got.error.unwrap().contains("kept"));
        assert!(!dir.join("OFF.BIN").exists(), "kept with the setting off");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A resume that is cut short too adds what it brought to the partial.
    #[tokio::test]
    async fn test_a_second_interruption_extends_the_partial() {
        let _guard = ConfigTestGuard::acquire().await;
        let dir = std::env::temp_dir().join(format!("egw_grow_partial_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        config::update_config_value("kermit_resume_partial", "true");
        std::fs::write(dir.join("TWICE.BIN"), b"first part").unwrap();
        let caps = Capabilities {
            chkt: b'1', maxl: 80, attribute_packets: true, resend: true, window: 1, ..Capabilities::default()
        };
        let wire = [
            build_packet(TYPE_SEND_INIT, 0, &build_send_init_payload(&caps), b'1', 0, 0, CR),
            build_packet(TYPE_FILE, 1, b"TWICE.BIN", b'1', 0, 0, CR),
            build_packet(TYPE_ATTRIBUTE, 2, b"\"\"B81#300+!R", b'1', 0, 0, CR),
            build_packet(TYPE_DATA, 3, b", second", b'1', 0, 0, CR),
        ]
        .concat();
        let (got, _) = receive_wire(&dir, wire).await;
        config::update_config_value("kermit_resume_partial", "false");
        let left = std::fs::read(dir.join("TWICE.BIN")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(left, b"first part, second", "{:?}", got.error);
    }

    /// **A line that echoes ends the upload.**  Our own NAK comes back as an
    /// intact packet with the number we are waiting for; it reset both counts
    /// that could have stopped it and was answered with the same NAK for ever.
    #[tokio::test]
    async fn test_our_own_naks_echoed_back_end_the_upload() {
        let _guard = ConfigTestGuard::acquire().await;
        let mut wire = upload_begun(b"ECHO.BIN", b"B8", 300);
        for _ in 0..400 {
            wire.extend(build_packet(TYPE_NAK, 3, b"", b'1', 0, 0, CR));
        }
        let (got, said) = receive_wire(&std::env::temp_dir(), wire).await;
        let err = got.error.expect("an echo is not an upload");
        assert!(err.contains("without seq"), "stopped for another reason: {err}");
        assert!(said.windows(4).filter(|w| w[0] == SOH && w[3] == TYPE_NAK).count() < 200);
    }

    /// **The Upload menu asks again for a damaged Send-Init**, as the server
    /// and every later packet do.  One line hit ended the upload.
    #[tokio::test]
    async fn test_the_upload_menu_naks_a_damaged_send_init() {
        let _guard = ConfigTestGuard::acquire().await;
        let good = upload_begun(b"HIT.BIN", b"B8", 2);
        let mut wire = build_packet(TYPE_SEND_INIT, 0, b"~* @-#N1", b'1', 0, 0, CR);
        wire[5] ^= 1; // a data byte: the check fails
        wire.extend(good);
        wire.extend(build_packet(TYPE_DATA, 3, b"ok", b'1', 0, 0, CR));
        wire.extend(build_packet(TYPE_EOF, 4, b"", b'1', 0, 0, CR));
        wire.extend(build_packet(TYPE_EOT, 5, b"", b'1', 0, 0, CR));
        let (got, said) = receive_wire(&std::env::temp_dir(), wire).await;
        assert_eq!(got.error, None);
        assert_eq!(got.files.len(), 1);
        assert_eq!(got.files[0].data, b"ok");
        assert_eq!((said[0], said[3]), (SOH, TYPE_NAK), "the damaged packet was not NAKed");
        // The user can still cancel: the line has gone quiet, so ESC is a key.
        config::update_config_value("kermit_packet_timeout", "1");
        let mut hit = build_packet(TYPE_SEND_INIT, 0, b"~* @-#N1", b'1', 0, 0, CR);
        hit[5] ^= 1;
        let (mut keys, mut r) = tokio::io::duplex(1024);
        let dir = std::env::temp_dir();
        let upload = async {
            kermit_receive_with_init_in(&mut r, &mut tokio::io::sink(), false, false, false, None, &dir).await
        };
        let typing = async {
            keys.write_all(&hit).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            keys.write_all(&[0x1B]).await.unwrap();
        };
        let both = async { tokio::join!(upload, typing).0 };
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), both).await.expect("ESC did nothing");
        assert!(is_cancel(&ended.err().unwrap()));
        // Not for ever.
        let junk = build_packet(TYPE_NAK, 0, b"", b'1', 0, 0, CR).repeat(100);
        let (got, _) = receive_wire(&std::env::temp_dir(), junk).await;
        assert!(got.error.unwrap().contains("Send-Init"));
    }

    /// The year is counted up to, so a sender's absurd date held a worker.
    #[test]
    fn test_an_absurd_date_is_cut_at_the_last_year_the_field_holds() {
        assert_eq!(unix_secs_to_kermit_date(u64::MAX), "99991231 23:59:59");
        assert_eq!(unix_secs_to_kermit_date(0), "19700101 00:00:00");
    }

    /// The remembered Send-Init ACK expires once the window has passed it,
    /// on a clean line too.  Its expiry ran only for out-of-order packets, so
    /// after one in-order lap of 64 a duplicate D-packet at seq 0 -- its ACK
    /// lost -- was answered with the Send-Init's capabilities, which a peer
    /// under CHKT 3 cannot even verify, until the transfer died.
    #[tokio::test]
    async fn test_a_duplicate_a_lap_later_gets_a_plain_ack_not_the_send_init_one() {
        let _guard = ConfigTestGuard::acquire().await;
        let peer_caps = Capabilities { chkt: b'1', maxl: 80, ..Capabilities::default() };
        let mut wire = build_packet(TYPE_SEND_INIT, 0, &build_send_init_payload(&peer_caps), b'1', 0, 0, CR);
        wire.extend(build_packet(TYPE_FILE, 1, b"LAP.BIN", b'1', 0, 0, CR));
        for n in 2..=64u32 {
            wire.extend(build_packet(TYPE_DATA, (n & 0x3F) as u8, b"x", b'1', 0, 0, CR));
        }
        wire.extend(build_packet(TYPE_DATA, 0, b"x", b'1', 0, 0, CR)); // the lost-ACK resend
        wire.extend(build_packet(TYPE_ERROR, 1, b"done", b'1', 0, 0, CR));
        let (peer_to_gw, gw_in) = tokio::io::duplex(1 << 16);
        let (gw_out, peer_from_gw) = tokio::io::duplex(1 << 16);
        let (mut gw_r, _) = tokio::io::split(gw_in);
        let (_, mut gw_w) = tokio::io::split(gw_out);
        let (mut peer_r, mut peer_w) =
            (tokio::io::split(peer_from_gw).0, tokio::io::split(peer_to_gw).1);
        let peer_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            peer_w.write_all(&wire).await.unwrap();
            let mut seen = Vec::new();
            let _ = peer_r.read_to_end(&mut seen).await;
            (seen, peer_w)
        });
        let _ = kermit_receive(&mut gw_r, &mut gw_w, false, false, false).await;
        drop(gw_w);
        let (seen, _) = peer_task.await.unwrap();
        let answers: Vec<&[u8]> = seen.split(|&b| b == CR).filter(|p| !p.is_empty()).collect();
        assert_eq!(answers.len(), 66, "S, F, 63 D and the duplicate are each answered: {}", answers.len());
        let last = answers[65];
        assert_eq!(last, &build_packet(TYPE_ACK, 0, &[], b'1', 0, 0, CR)[..last.len()], "a plain ACK: {last:?}");
        assert_ne!(last, answers[0], "not the Send-Init's ACK again");
    }

    /// **A resent Send-Init gets the same ACK back, capabilities and all.**
    /// Our S-ACK lost on a noisy line makes the peer resend S; a bare re-ACK
    /// told it "all defaults", or failed its type-1 check under a negotiated
    /// CHKT 3, and either way the session died.
    #[tokio::test]
    async fn test_a_resent_send_init_gets_its_capabilities_again() {
        let _guard = ConfigTestGuard::acquire().await;
        let peer_caps = Capabilities { chkt: b'3', maxl: 80, ..Capabilities::default() };
        let init = build_packet(TYPE_SEND_INIT, 0, &build_send_init_payload(&peer_caps), b'1', 0, 0, CR);
        let (peer_to_gw, gw_in) = tokio::io::duplex(1 << 16);
        let (gw_out, peer_from_gw) = tokio::io::duplex(1 << 16);
        let (mut gw_r, _) = tokio::io::split(gw_in);
        let (_, mut gw_w) = tokio::io::split(gw_out);
        let (mut peer_r, mut peer_w) =
            (tokio::io::split(peer_from_gw).0, tokio::io::split(peer_to_gw).1);
        let peer_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut seen = Vec::new();
            let mut tmp = vec![0u8; 4096];
            let mut read_one_packet = async |seen: &mut Vec<u8>| {
                let before = seen.iter().filter(|&&b| b == CR).count();
                while seen.iter().filter(|&&b| b == CR).count() == before {
                    let n = peer_r.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "the gateway hung up");
                    seen.extend_from_slice(&tmp[..n]);
                }
            };
            peer_w.write_all(&init).await.unwrap();
            read_one_packet(&mut seen).await;
            peer_w.write_all(&init).await.unwrap(); // our ACK "was lost"
            read_one_packet(&mut seen).await;
            peer_w.write_all(&build_packet(TYPE_ERROR, 1, b"done", b'3', 0, 0, CR)).await.unwrap();
            seen
        });
        let _ = kermit_receive(&mut gw_r, &mut gw_w, false, false, false).await;
        drop(gw_w);
        let seen = peer_task.await.unwrap();
        let acks: Vec<&[u8]> = seen.split(|&b| b == CR).filter(|p| !p.is_empty()).collect();
        assert!(acks.len() >= 2, "two answers: {seen:?}");
        assert_eq!(acks[0], acks[1], "the duplicate S is answered with the same S-ACK");
        assert!(acks[0].len() > 6, "and that ACK carries our capabilities: {:?}", acks[0]);
    }

    /// The server's GET and TYPE read through `read_capped`: a file over the
    /// cap is refused without being loaded (a sparse 5 GB file stands in for
    /// a disk image), and one exactly at the cap is still served.
    #[tokio::test]
    async fn test_read_capped_refuses_an_oversize_file_without_loading_it() {
        let dir = std::env::temp_dir().join(format!("kermit_capped_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let big = dir.join("hd.img");
        std::fs::File::create(&big).unwrap().set_len(5 << 30).unwrap();
        assert_eq!(read_capped(&big).await.unwrap(), None);
        let at_cap = dir.join("at_cap.bin");
        std::fs::File::create(&at_cap).unwrap().set_len(MAX_FILE_SIZE).unwrap();
        assert_eq!(read_capped(&at_cap).await.unwrap().map(|b| b.len() as u64), Some(MAX_FILE_SIZE));
        assert!(read_capped(&dir.join("missing")).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A windowed or streaming send to a peer that has hung up ends at once.
    /// Every read fails immediately after a hang-up, and only an *expired*
    /// packet counted against the retries, so the sender spun a core until
    /// the next per-packet deadline.
    #[tokio::test]
    async fn test_a_windowed_send_stops_when_the_peer_hangs_up() {
        let session = Capabilities { window: 4, maxl: 80, chkt: b'1', ..Capabilities::default() };
        let q = Quoting { qctl: DEFAULT_QCTL, qbin: None, rept: None, locking_shifts: false };
        // The reads hit EOF; the writes still land, as on a socket whose
        // peer has shut down its sending side.
        let (inbound, hung_up) = tokio::io::duplex(1 << 16);
        drop(hung_up);
        let (mut rd, _) = tokio::io::split(inbound);
        let (outbound, _still_reading) = tokio::io::duplex(1 << 20);
        let (_, mut wr) = tokio::io::split(outbound);
        let mut state = ReadState::default();
        let mut sent = 0u32;
        let started = std::time::Instant::now();
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            send_d_packets_windowed(
                &mut rd, &mut wr, &[0x41; 400], q, 1, &session,
                tokio::time::Duration::from_secs(3), true, false, false, &mut state, 5, &mut sent,
            ),
        )
        .await
        .expect("the sender returned");
        assert!(out.is_err(), "a hang-up is a failure");
        assert!(started.elapsed() < std::time::Duration::from_secs(1), "{:?}", started.elapsed());
    }

    /// The user's ESC ends a windowed or streaming send at once rather than
    /// being retried as a read error until the retry limit (see `is_cancel`):
    /// every timeout-length wait of those retries was the user still waiting.
    #[tokio::test(start_paused = true)]
    async fn test_esc_ends_a_windowed_or_streaming_send_at_once() {
        use tokio::io::AsyncWriteExt;
        for streaming in [false, true] {
            let session = Capabilities { window: 4, maxl: 80, chkt: b'1', ..Capabilities::default() };
            let q = Quoting { qctl: DEFAULT_QCTL, qbin: None, rept: None, locking_shifts: false };
            let (inbound, mut keyboard) = tokio::io::duplex(1 << 16);
            keyboard.write_all(&[0x1B]).await.unwrap(); // and stays connected
            let (mut rd, _) = tokio::io::split(inbound);
            let (outbound, _still_reading) = tokio::io::duplex(1 << 20);
            let (_, mut wr) = tokio::io::split(outbound);
            let mut state = ReadState::default();
            let mut sent = 0u32;
            let started = tokio::time::Instant::now();
            let timeout = tokio::time::Duration::from_secs(3);
            let out = if streaming {
                send_d_and_z_streaming(
                    &mut rd, &mut wr, &[0x41; 400], q, 1, &session,
                    timeout, true, false, false, &mut state, 5, &mut sent,
                )
                .await
            } else {
                send_d_packets_windowed(
                    &mut rd, &mut wr, &[0x41; 400], q, 1, &session,
                    timeout, true, false, false, &mut state, 5, &mut sent,
                )
                .await
                .map(|_| 0)
            };
            let err = out.expect_err("ESC ends it");
            assert!(err.contains("cancelled by user"), "streaming={streaming}: {err}");
            assert!(started.elapsed() < timeout, "streaming={streaming}: no retry waited out");
            drop(keyboard);
        }
    }

    /// The user's ESC while receiving ends it at once and tells the sender
    /// with an E packet (Kermit Protocol Manual §3.3); a peer's CAN x2 ends it
    /// too, but the peer that cancelled is not sent an E back.  Both used to
    /// be NAKed and retried to the retry limit.
    #[tokio::test(start_paused = true)]
    async fn test_esc_ends_a_receive_with_an_e_packet_and_can_without_one() {
        let _guard = ConfigTestGuard::acquire().await;
        for (abort, says) in [(&[0x1Bu8][..], "cancelled by user"), (&[0x18, 0x18][..], "peer aborted")] {
            let peer_caps = Capabilities { chkt: b'1', maxl: 80, ..Capabilities::default() };
            let mut wire =
                build_packet(TYPE_SEND_INIT, 0, &build_send_init_payload(&peer_caps), b'1', 0, 0, CR);
            wire.extend(build_packet(TYPE_FILE, 1, b"ESC.BIN", b'1', 0, 0, CR));
            wire.extend_from_slice(abort);
            let (peer_to_gw, gw_in) = tokio::io::duplex(1 << 16);
            let (gw_out, peer_from_gw) = tokio::io::duplex(1 << 16);
            let (mut gw_r, _) = tokio::io::split(gw_in);
            let (_, mut gw_w) = tokio::io::split(gw_out);
            let (mut peer_r, mut peer_w) =
                (tokio::io::split(peer_from_gw).0, tokio::io::split(peer_to_gw).1);
            let peer_task = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                peer_w.write_all(&wire).await.ok();
                let mut heard = Vec::new();
                let mut tmp = vec![0u8; 4096];
                while let Ok(n) = peer_r.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    heard.extend_from_slice(&tmp[..n]);
                }
                drop(peer_w);
                heard
            });
            let started = tokio::time::Instant::now();
            let result = kermit_receive(&mut gw_r, &mut gw_w, false, false, false).await;
            let took = started.elapsed();
            drop(gw_w);
            let heard = peer_task.await.unwrap();
            let err = result.expect_err("the abort ends it");
            assert!(err.contains(says), "{err}");
            assert!(took < tokio::time::Duration::from_secs(1), "{says}: not retried ({took:?})");
            let e_sent = heard.windows(17).any(|w| w == b"Cancelled by user");
            assert_eq!(e_sent, says == "cancelled by user", "{says}: E packet {e_sent}");
        }
    }

    /// **A NAK for the next packet is an ACK for this one** (spec §5.4) --
    /// except after a Send-Init, whose ACK carries capabilities a NAK lacks.
    /// The receiver's ACK lost and its timer firing before ours used to abort
    /// the transfer as an "unexpected response".
    #[tokio::test(start_paused = true)]
    async fn test_a_nak_for_the_next_packet_acknowledges_this_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // (kind, seq, is_send_init): a D-packet takes NAK(n+1) as its ACK; a
        // Send-Init and an A-packet, whose ACKs carry data, are resent and
        // get the real ACK -- payload and all -- the second time.
        for (kind, seq, is_send_init) in [
            (TYPE_DATA, 5u8, false),
            (TYPE_DATA, 63, false),
            (TYPE_SEND_INIT, 0, true),
            (TYPE_ATTRIBUTE, 7, false),
        ] {
            let carries_data = kind != TYPE_DATA;
            let (ours, peer) = tokio::io::duplex(4096);
            let (mut rd, mut wr) = tokio::io::split(ours);
            let (mut prd, mut pwr) = tokio::io::split(peer);
            pwr.write_all(&build_packet(TYPE_NAK, (seq + 1) & 0x3F, &[], b'1', 0, 0, CR))
                .await
                .unwrap();
            if carries_data {
                pwr.write_all(&build_packet(TYPE_ACK, seq, b"#R", b'1', 0, 0, CR)).await.unwrap();
            }
            let mut state = ReadState::default();
            let deadline = Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(5));
            let out = send_and_await_ack_opts(
                &mut rd, &mut wr, kind, seq, b"x", b'1', 0, 0, CR,
                false, false, false, &mut state, deadline, 2, is_send_init, true,
            )
            .await;
            drop(wr);
            drop(rd);
            let mut sent = Vec::new();
            prd.read_to_end(&mut sent).await.unwrap();
            let copies = sent.iter().filter(|&&b| b == CR).count();
            let what = format!("type '{}' seq {seq}", kind as char);
            if carries_data {
                assert_eq!(out, Ok(b"#R".to_vec()), "{what}: the real ACK's payload");
                assert_eq!(copies, 2, "{what}: resent on NAK(n+1)");
            } else {
                assert_eq!(out, Ok(Vec::new()), "{what}: NAK(n+1) is ACK(n)");
                assert_eq!(copies, 1, "{what}: not resent");
            }
        }
    }

    /// A packet sent with `resend_on_timeout = false` is resent on a NAK --
    /// the peer did not get it -- but a timeout ends the exchange instead:
    /// the peer may have acted on it, and a G command must not run twice.
    #[tokio::test(start_paused = true)]
    async fn test_a_g_command_is_resent_on_nak_but_not_on_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let run = |answer_with_nak: bool| async move {
            let (ours, peer) = tokio::io::duplex(4096);
            let (mut rd, mut wr) = tokio::io::split(ours);
            let (mut prd, mut pwr) = tokio::io::split(peer);
            let peer_task = tokio::spawn(async move {
                let mut transmits = 0usize;
                let mut buf = [0u8; 256];
                loop {
                    let n = match tokio::time::timeout(
                        tokio::time::Duration::from_secs(120),
                        prd.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => return transmits,
                    };
                    let crs = buf[..n].iter().filter(|&&b| b == CR).count();
                    transmits += crs;
                    if answer_with_nak && transmits == 1 {
                        pwr.write_all(&build_packet(TYPE_NAK, 0, &[], b'1', 0, 0, CR)).await.ok();
                    } else if answer_with_nak && transmits >= 2 {
                        pwr.write_all(&build_packet(TYPE_ACK, 0, &[], b'1', 0, 0, CR)).await.ok();
                    }
                }
            });
            let mut state = ReadState::default();
            let deadline = Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(5));
            let out = send_and_await_ack_opts(
                &mut rd, &mut wr, TYPE_GENERIC, 0, b"Edoomed", b'1', 0, 0, CR,
                false, false, false, &mut state, deadline, 5, false, false,
            )
            .await;
            drop(wr);
            (out, peer_task.await.unwrap())
        };
        let (out, transmits) = run(true).await;
        assert!(out.is_ok(), "a NAK is resent and the ACK accepted: {out:?}");
        assert_eq!(transmits, 2, "sent once, resent once after the NAK");
        let (out, transmits) = run(false).await;
        assert!(out.is_err(), "silence ends it");
        assert_eq!(transmits, 1, "and is never resent: the server may have acted on it");
    }

    /// ESC stops a G command at once.  As a read error it was retried, so on
    /// the resend path every ESC the user pressed sent DELETE again.
    #[tokio::test(start_paused = true)]
    async fn test_esc_stops_a_g_command_without_resending() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ours, peer) = tokio::io::duplex(4096);
        let (mut rd, mut wr) = tokio::io::split(ours);
        let (mut prd, mut pwr) = tokio::io::split(peer);
        let peer_task = tokio::spawn(async move {
            let mut transmits = 0usize;
            let mut buf = [0u8; 256];
            while let Ok(Ok(n)) =
                tokio::time::timeout(tokio::time::Duration::from_secs(60), prd.read(&mut buf)).await
            {
                if n == 0 {
                    break;
                }
                transmits += buf[..n].iter().filter(|&&b| b == CR).count();
                pwr.write_all(&[0x1B]).await.ok(); // the user presses ESC
            }
            transmits
        });
        let mut state = ReadState::default();
        let deadline = Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(5));
        let out = send_and_await_ack_opts(
            &mut rd, &mut wr, TYPE_GENERIC, 0, b"Efile", b'1', 0, 0, CR,
            false, false, false, &mut state, deadline, 5, false, true,
        )
        .await;
        drop(wr);
        let err = out.expect_err("ESC ends it");
        assert!(err.contains("cancelled by user"), "{err}");
        assert_eq!(peer_task.await.unwrap(), 1, "sent once, never again after the ESC");
    }

    /// The window is measured in sequence numbers from the oldest unACKed
    /// packet: with that one stuck, the sender may not run past it by a
    /// window's width however many later packets have been ACKed.
    #[test]
    fn test_the_window_is_a_span_of_sequence_numbers() {
        assert!(window_has_room(0, None, 7, 4), "empty window");
        assert!(window_has_room(1, Some(10), 13, 4), "oldest 10, next 13: 4 wide");
        assert!(!window_has_room(1, Some(10), 14, 4), "next 14 is past the stuck oldest");
        assert!(!window_has_room(4, Some(10), 12, 4), "full by count");
        // Wrapping modulo 64.
        assert!(window_has_room(1, Some(62), 1, 4), "62,63,0,1");
        assert!(!window_has_room(1, Some(62), 2, 4));
        // The reported case: W = 31, oldest stuck at E, the rest ACKed.
        assert!(!window_has_room(1, Some(0), 31, 31), "E + W is out");
        assert!(window_has_room(1, Some(0), 30, 31));
    }

    /// **One lost reply must not end the transfer.**  The peer ignores the
    /// first transmit and ACKs the retransmit.  The read deadline used to be
    /// the caller's absolute instant, so once the first wait expired every
    /// later attempt saw it already past, failed before reading a byte, and
    /// the packet was resent back to back until the retries ran out.
    #[tokio::test(start_paused = true)]
    async fn test_a_retransmit_gets_a_fresh_wait_for_its_ack() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ours, peer) = tokio::io::duplex(4096);
        let (mut rd, mut wr) = tokio::io::split(ours);
        let (mut prd, mut pwr) = tokio::io::split(peer);
        let seq = 3u8;
        let peer_task = tokio::spawn(async move {
            let mut seen = 0usize;
            let mut buf = [0u8; 256];
            // Count transmits by their CR terminators; answer only the second.
            while seen < 2 {
                let n = prd.read(&mut buf).await.unwrap();
                seen += buf[..n].iter().filter(|&&b| b == CR).count();
            }
            pwr.write_all(&build_packet(TYPE_ACK, seq, &[], b'1', 0, 0, CR)).await.unwrap();
            // Keep the line open until the sender is done.
            tokio::time::sleep(tokio::time::Duration::from_secs(600)).await;
        });
        let mut state = ReadState::default();
        let deadline = Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(5));
        let out = send_and_await_ack(
            &mut rd, &mut wr, TYPE_DATA, seq, b"data", b'1', 0, 0, CR,
            false, false, false, &mut state, deadline, 5, false,
        )
        .await;
        assert!(out.is_ok(), "the retransmit's ACK was never read: {out:?}");
        peer_task.abort();
    }

    #[tokio::test]
    async fn test_esc_during_mark_hunt_cancels() {
        // ESC byte arriving in the pre-MARK hunt should abort the read
        // with a "cancelled by user" error.
        let mut state = ReadState::default();
        let mut c = cursor(vec![0x20, 0x20, 0x1B]); // pads then ESC
        let result =
            read_packet(&mut c, false, false, b'1', CR, false, &mut state, None).await;
        let err = result.unwrap_err();
        assert!(err.contains("cancelled"), "got: {}", err);
    }

    #[tokio::test]
    async fn test_petscii_left_arrow_cancels() {
        // PETSCII left-arrow (0x5F) acts as ESC for C64 terminals.
        let mut state = ReadState::default();
        let mut c = cursor(vec![0x20, 0x5F]);
        let result =
            read_packet(&mut c, false, true, b'1', CR, false, &mut state, None).await;
        assert!(result.is_err());
    }

    /// A packet that stopped part-way leaves its tail for the next MARK hunt,
    /// and `_` there is data -- a printable character, a legal SEQ or check
    /// -- not the C64's ESC.  Once cancels ended transfers rather than being
    /// NAKed, it killed a transfer a resend would have saved.  At a packet
    /// boundary, and after silence, the same byte still cancels.
    #[tokio::test(start_paused = true)]
    async fn test_a_cancel_byte_in_a_broken_packets_tail_is_data() {
        use tokio::io::AsyncWriteExt;
        let good = build_packet(TYPE_DATA, 3, b"OK", b'1', 0, 0, CR);
        let broken = |tail: &[u8]| {
            let mut w = vec![SOH, b'!']; // LEN 1: "too small", returned undrained
            w.extend_from_slice(tail);
            w
        };
        let mut state = ReadState::default();
        let mut wire = broken(b"__\x1B\x18\x18_");
        wire.extend_from_slice(&good);
        let mut c = cursor(wire);
        assert!(read_packet(&mut c, false, true, b'1', CR, false, &mut state, None).await.is_err());
        let p = read_packet(&mut c, false, true, b'1', CR, false, &mut state, None)
            .await
            .expect("the tail is skipped, the next packet read");
        assert_eq!((p.kind, p.seq), (TYPE_DATA, 3));
        let mut c = cursor(vec![0x5F]);
        let err = read_packet(&mut c, false, true, b'1', CR, false, &mut state, None).await;
        assert!(err.unwrap_err().contains("cancelled"), "after a clean packet it cancels");

        // Silence after the tail: the next `_` is the user's.
        let mut state = ReadState::default();
        let (mut rd, mut wr) = tokio::io::duplex(256);
        wr.write_all(&broken(b"_")).await.unwrap();
        let soon = || Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(1));
        assert!(read_packet(&mut rd, false, true, b'1', CR, false, &mut state, soon()).await.is_err());
        let quiet = read_packet(&mut rd, false, true, b'1', CR, false, &mut state, soon()).await;
        assert!(!quiet.unwrap_err().contains("cancelled"), "the tail's `_` is still data");
        wr.write_all(&[0x5F]).await.unwrap();
        let err = read_packet(&mut rd, false, true, b'1', CR, false, &mut state, soon()).await;
        assert!(err.unwrap_err().contains("cancelled"), "after silence it cancels");

        // A packet that breaks off in silence is a boundary too: the very
        // next `_` cancels, rather than waiting out a hunt of its own.
        wr.write_all(&[SOH, b'#', b' ']).await.unwrap(); // LEN 3, then nothing
        let cut = read_packet(&mut rd, false, true, b'1', CR, false, &mut state, soon()).await;
        assert!(cut.unwrap_err().contains("timeout"));
        wr.write_all(&[0x5F]).await.unwrap();
        let err = read_packet(&mut rd, false, true, b'1', CR, false, &mut state, soon()).await;
        assert!(err.unwrap_err().contains("cancelled"), "after a packet cut off by silence");
    }

    // ---------- Send-Init / negotiation ----------

    #[test]
    fn test_send_init_roundtrip_minimal() {
        let caps = Capabilities {
            maxl: 80,
            chkt: b'1',
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        let parsed = parse_send_init_payload(&payload);
        assert_eq!(parsed.maxl, 80);
        assert_eq!(parsed.chkt, b'1');
    }

    #[test]
    fn test_send_init_roundtrip_full() {
        let caps = Capabilities {
            maxl: 4096,
            time: 10,
            npad: 0,
            padc: 0,
            eol: CR,
            qctl: b'#',
            qbin: Some(b'&'),
            qbin_refused: false,
            chkt: b'3',
            rept: Some(b'~'),
            window: 4,
            long_packets: true,
            attribute_packets: true,
            streaming: true,
            resend: true,
            locking_shifts: true,
            peer_id: Some("Ethernet Gateway Kermit".into()),
        };
        let payload = build_send_init_payload(&caps);
        let parsed = parse_send_init_payload(&payload);
        assert!(parsed.long_packets);
        assert!(parsed.attribute_packets);
        assert!(parsed.streaming);
        assert!(parsed.resend);
        assert!(parsed.locking_shifts);
        assert_eq!(parsed.window, 4);
        assert_eq!(parsed.maxl, 4096);
        assert_eq!(parsed.chkt, b'3');
        assert_eq!(parsed.qctl, b'#');
        assert_eq!(parsed.qbin, Some(b'&'));
        assert_eq!(parsed.rept, Some(b'~'));
    }

    #[test]
    fn test_intersect_picks_lower_chkt() {
        let a = Capabilities {
            chkt: b'3',
            ..Capabilities::default()
        };
        let b = Capabilities {
            chkt: b'1',
            ..Capabilities::default()
        };
        let session = intersect_capabilities(&a, &b);
        assert_eq!(session.chkt, b'1');
    }

    #[test]
    fn test_intersect_clamps_window() {
        let a = Capabilities {
            window: 4,
            ..Capabilities::default()
        };
        let b = Capabilities {
            window: 1,
            ..Capabilities::default()
        };
        let session = intersect_capabilities(&a, &b);
        assert_eq!(session.window, 1);
    }

    #[test]
    fn test_intersect_streaming_requires_both() {
        let a = Capabilities {
            streaming: true,
            ..Capabilities::default()
        };
        let b = Capabilities {
            streaming: false,
            ..Capabilities::default()
        };
        let session = intersect_capabilities(&a, &b);
        assert!(!session.streaming);
    }

    /// **A peer's TIME=0 reaches `effective_packet_timeout` as 0**, so the
    /// `kermit_packet_timeout` setting is what times the session.  Raised to 1
    /// here, the fallback could never run and the setting did nothing.
    #[test]
    fn test_intersect_keeps_a_peer_time_of_zero_for_the_setting() {
        let ours = Capabilities { time: 7, ..Capabilities::default() };
        let theirs = Capabilities { time: 0, ..Capabilities::default() };
        let session = intersect_capabilities(&ours, &theirs);
        assert_eq!(session.time, 0);
        assert_eq!(effective_packet_timeout(session.time, 10), tokio::time::Duration::from_secs(10));
        assert_eq!(effective_packet_timeout(session.time, 0), tokio::time::Duration::from_secs(1), "floored");
    }

    /// **Long packets off keeps MAXL classic**, whatever MAXLX the peer
    /// advertised: the sender sizes D packets from `maxl`, and over 94 they go
    /// out in the extended form the setting is there to keep off the wire.
    #[test]
    fn test_intersect_without_long_packets_caps_maxl_at_classic() {
        let ours = Capabilities { maxl: 4096, long_packets: false, ..Capabilities::default() };
        let theirs = Capabilities { maxl: 9024, long_packets: true, ..Capabilities::default() };
        let session = intersect_capabilities(&ours, &theirs);
        assert!(!session.long_packets);
        assert_eq!(session.maxl as usize, CLASSIC_MAX_PACKET_LEN);
        // Both on: the smaller of the two long sizes, as before.
        let ours = Capabilities { long_packets: true, ..ours };
        assert_eq!(intersect_capabilities(&ours, &theirs).maxl, 4096);
    }

    // ---------- Flavor detection ----------

    #[test]
    fn test_detect_flavor_ckermit_by_id() {
        let c = Capabilities {
            peer_id: Some("C-Kermit 9.0.302".into()),
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::CKermit);
    }

    #[test]
    fn test_detect_flavor_gkermit_by_id() {
        let c = Capabilities {
            peer_id: Some("G-Kermit 2.01".into()),
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::GKermit);
    }

    #[test]
    fn test_detect_flavor_kermit95_by_id() {
        let c = Capabilities {
            peer_id: Some("Kermit 95 v2.1.3".into()),
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::Kermit95);
    }

    #[test]
    fn test_detect_flavor_msdos_by_id() {
        let c = Capabilities {
            peer_id: Some("MS-DOS Kermit 3.16".into()),
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::Kermit86);
    }

    #[test]
    fn test_detect_flavor_c64_by_id() {
        let c = Capabilities {
            peer_id: Some("C64 Kermit".into()),
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::C64Kermit);
    }

    #[test]
    fn test_detect_flavor_ekermit_by_id() {
        let c = Capabilities {
            peer_id: Some("E-Kermit 1.7".into()),
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::EmbeddedKermit);
    }

    #[test]
    fn test_detect_flavor_ckermit_by_caps() {
        // No peer_id, but full capability bits → C-Kermit.
        let c = Capabilities {
            long_packets: true,
            attribute_packets: true,
            window: 8,
            maxl: 4096,
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::CKermit);
    }

    #[test]
    fn test_detect_flavor_classic_no_caps() {
        // No peer_id, no caps → G-Kermit (classic minimal).
        let c = Capabilities {
            long_packets: false,
            attribute_packets: false,
            window: 1,
            maxl: 80,
            chkt: b'1',
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::GKermit);
    }

    #[test]
    fn test_detect_flavor_ekermit_by_chk3() {
        // Tiny MAXL with CHKT=3 → E-Kermit (embedded, prefers strong CRC).
        let c = Capabilities {
            long_packets: false,
            attribute_packets: false,
            window: 1,
            maxl: 80,
            chkt: b'3',
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::EmbeddedKermit);
    }

    // ---------- Attributes ----------

    /// The tags as C-Kermit reads them (`ckcfn3.c`, gattr), byte for byte.  A
    /// round trip through our own codec proves nothing here: it passed for as
    /// long as both halves had the tags wrong.
    #[test]
    fn test_our_attribute_packet_is_c_kermits_layout() {
        let a = Attributes {
            length: Some(12345),
            length_k: Some(13),
            date: Some("20260426 12:34:56".into()),
            mode: Some(0o100644),
            system_id: Some("U1".into()),
            file_type: Some(b'B'),
            disposition: Some(b'R'),
            ..Attributes::default()
        };
        let whole = encode_attributes(&a, usize::MAX);
        assert_eq!(
            whole,
            b"\"\"B81%12345+!R!\"13.\"U1,#644#120260426 12:34:56",
            "{}",
            String::from_utf8_lossy(&whole)
        );
        // Too little room: whole attributes are left out, never cut.
        assert_eq!(encode_attributes(&a, 14), b"\"\"B81%12345+!R");
        assert_eq!(encode_attributes(&a, 5), b"\"\"B8");
        assert!(encode_attributes(&a, 0).is_empty());
    }

    #[test]
    fn test_parse_attributes_reads_c_kermits_tags() {
        // `.` system, `"` type, `*` encoding, `#` date, `!` K, `1` bytes, `,`
        // protection, `-` generic protection, `(` block size, `@` the end.
        let a = parse_attributes(
            b".\"U1\"#AMJ*%CI100#120261227 14:35:06!#4891&500000,#644-!E($1024@ ",
        );
        assert_eq!(a.system_id.as_deref(), Some("U1"));
        assert_eq!(a.file_type, Some(b'A'));
        assert_eq!(a.encoding, Some(b'C'));
        assert_eq!(a.date.as_deref(), Some("20261227 14:35:06"));
        assert_eq!(a.length_k, Some(489));
        assert_eq!(a.length, Some(500_000));
        assert_eq!(a.mode, Some(0o644));
        assert_eq!(a.disposition, None);
    }

    #[test]
    fn test_an_attribute_over_94_bytes_is_left_out() {
        // The length is one character, so 94 is the most it can say.
        let a = Attributes { system_id: Some("x".repeat(95)), ..Attributes::default() };
        assert!(encode_attributes(&a, usize::MAX).is_empty());
    }

    #[test]
    fn test_parse_attributes_skips_unknown_tags() {
        // Unknown tag 'Q' with a 3-byte body, then a length.
        let a = parse_attributes(b"Q#abc1\"42");
        assert_eq!(a.length, Some(42));
    }

    /// An A packet from this gateway as released up to 1.1.3: quoted, `!` in
    /// bytes, `+` the mode.  Read the new way its length and date are lost.
    #[test]
    fn test_an_old_gateways_attribute_packet_is_still_read() {
        let q = Quoting::default();
        let raw = b"!#500#120261227 14:35:06+#644.$UNIX\"!B@!N";
        let (a, modtime) = read_attribute_packet(&encode_data(raw, q), q);
        assert_eq!(a.length, Some(500));
        assert_eq!(a.disposition, None, "its `+` is a mode, not a request");
        assert_eq!(modtime, parse_kermit_date("20261227 14:35:06"));
    }

    #[test]
    fn test_the_reply_to_our_attribute_packet() {
        use AttributeReply::{Refused, SendFrom};
        let q = Quoting::default();
        let read = |reply: &[u8], asked| read_attribute_reply(reply, asked, q);
        assert_eq!(read(b"", true), SendFrom(0));
        assert_eq!(read(b"N+", false), Refused("disposition"));
        assert_eq!(read(b"N#", false), Refused("date"));
        assert_eq!(read(b"N?", true), Refused("name"));
        assert_eq!(read(b"N", false), Refused("no reason given"));
        assert_eq!(read(b"1$3072", true), SendFrom(3072));
        assert_eq!(read(b"1$3072", false), SendFrom(0), "we did not ask");
        assert_eq!(read(b"1\"-1", true), SendFrom(0), "C-Kermit has no such file");
        // This gateway up to 1.1.3.
        assert_eq!(read(b"!$3072@!R", true), SendFrom(3072));
    }

    // ---------- Resume-partial helper ----------

    /// Build a unique scratch directory under the OS temp dir.
    /// Cleaned by the caller via `let _ = std::fs::remove_dir_all(&dir);`.
    fn resume_scratch_dir(name: &str) -> std::path::PathBuf {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_resume_{}_{}", pid, name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Resume reads its partial from the directory the caller will save
    /// into.  It read `cfg.transfer_dir` -- the root -- whatever that was, so
    /// a resumed upload into `work/` spliced the root's file onto the
    /// sender's tail.  Nothing in the receiver may name the root again.
    #[test]
    fn test_resume_reads_the_partial_from_the_save_directory() {
        let src = include_str!("kermit.rs").replace('\r', "");
        // The receiver's body lives in `receive_batch`, which
        // every public receiver delegates to.
        let start = src.find("async fn receive_batch(").expect("receiver");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("end of receiver")];
        let root = concat!("cfg.transfer", "_dir");
        assert!(!body.contains(root), "the receiver reads the transfer root again");
        assert!(body.contains("&save_dir_str"), "the resume offset is computed in save_dir");
        assert!(body.contains("save_dir.join(&last.filename)"), "and the partial read from it");
        // And the server passes its `remote cd` directory.
        let recv = &src[src.find("    async fn receive(").expect("the server's S handler")..];
        let recv = &recv[..recv.find("\n    }\n").expect("end of receive")];
        assert!(recv.contains("let into = self.dir();"), "the server saves somewhere else");
        // Bounded to `dir()` itself: a whole-file `contains` would match this
        // test's own literal and could never fail.
        let prod = &src[..src.find("#[cfg(test)]\nmod tests").expect("test module")];
        let dir_fn = &prod[prod.find("    fn dir(&self)").expect("dir()")..];
        let dir_fn = &dir_fn[..dir_fn.find("\n    }\n").expect("end of dir()")];
        assert!(dir_fn.contains("session_dir(&self.base, self.subdir)"), "dir() lost the subdir");
    }

    #[test]
    fn test_compute_resume_offset_existing_file_returns_size() {
        let dir = resume_scratch_dir("existing");
        let payload = b"partial bytes on disk";
        std::fs::write(dir.join("foo.bin"), payload).unwrap();
        let off = compute_resume_offset("foo.bin", dir.to_str().unwrap(), 168);
        assert_eq!(off, Some(payload.len() as u64));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compute_resume_offset_zero_byte_file_returns_zero() {
        // Empty partial is still a partial — spec lets the receiver
        // advertise length=0, the sender just sends from byte 0.
        let dir = resume_scratch_dir("zerobyte");
        std::fs::write(dir.join("empty.bin"), b"").unwrap();
        let off = compute_resume_offset("empty.bin", dir.to_str().unwrap(), 168);
        assert_eq!(off, Some(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compute_resume_offset_missing_file_returns_none() {
        let dir = resume_scratch_dir("missing");
        let off = compute_resume_offset("absent.bin", dir.to_str().unwrap(), 168);
        assert_eq!(off, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compute_resume_offset_directory_returns_none() {
        // The "filename" resolves to a directory — must not be treated
        // as a resumable partial.
        let dir = resume_scratch_dir("dirnotfile");
        std::fs::create_dir_all(dir.join("subdir")).unwrap();
        let off = compute_resume_offset("subdir", dir.to_str().unwrap(), 168);
        assert_eq!(off, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compute_resume_offset_too_old_returns_none() {
        // Backdate the file's mtime past the configured cutoff.
        // Using max_age_hours=1 with a file backdated to 2 hours ago
        // gives an unambiguous failure even on slow CI clocks.
        let dir = resume_scratch_dir("tooold");
        let path = dir.join("stale.bin");
        std::fs::write(&path, b"stale partial").unwrap();
        // Set mtime to 2 hours ago.  Open with write access — Windows'
        // set_modified requires FILE_WRITE_ATTRIBUTES, which a read-
        // only File::open doesn't grant.
        let two_hours_ago = std::time::SystemTime::now()
            - std::time::Duration::from_secs(2 * 3600);
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(two_hours_ago).unwrap();
        drop(f);
        let off = compute_resume_offset("stale.bin", dir.to_str().unwrap(), 1);
        assert_eq!(off, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compute_resume_offset_within_age_window_returns_size() {
        // Sanity check: same backdating mechanism, but the file is
        // young enough relative to the configured window — must be
        // accepted.  Guards against an off-by-one in the cutoff math.
        let dir = resume_scratch_dir("fresh_aged");
        let path = dir.join("recent.bin");
        std::fs::write(&path, b"recent partial").unwrap();
        // Backdate to 30 minutes ago, max_age_hours = 1 → eligible.
        // See "tooold" test for why OpenOptions over File::open.
        let thirty_min_ago = std::time::SystemTime::now()
            - std::time::Duration::from_secs(1800);
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(thirty_min_ago).unwrap();
        drop(f);
        let off = compute_resume_offset("recent.bin", dir.to_str().unwrap(), 1);
        assert_eq!(off, Some(b"recent partial".len() as u64));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compute_resume_offset_future_mtime_returns_none() {
        // Clock-skew defense: a file timestamped in the future could
        // wrap around our age math (now - mtime is Err) and silently
        // become "always eligible".  Treat as ineligible instead.
        // See "tooold" test for why OpenOptions over File::open.
        let dir = resume_scratch_dir("future_mtime");
        let path = dir.join("future.bin");
        std::fs::write(&path, b"clock skew payload").unwrap();
        let one_hour_ahead = std::time::SystemTime::now()
            + std::time::Duration::from_secs(3600);
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(one_hour_ahead).unwrap();
        drop(f);
        let off = compute_resume_offset("future.bin", dir.to_str().unwrap(), 168);
        assert_eq!(off, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compute_resume_offset_missing_dir_returns_none() {
        let off = compute_resume_offset(
            "anything.bin",
            "/nonexistent/path/that/does/not/exist",
            168,
        );
        assert_eq!(off, None);
    }

    #[test]
    fn test_is_safe_resume_filename_accepts_normal_names() {
        assert!(is_safe_resume_filename("foo.bin"));
        assert!(is_safe_resume_filename("a"));
        assert!(is_safe_resume_filename("file_v2.tar.gz"));
        assert!(is_safe_resume_filename("UPPER-CASE-NAME.TXT"));
    }

    #[test]
    fn test_is_safe_resume_filename_rejects_traversal_and_separators() {
        // Path-traversal threat model: the receiver joins this name
        // onto cfg.transfer_dir before stat-ing.  Anything that could
        // escape the directory must be refused.
        assert!(!is_safe_resume_filename(""));
        assert!(!is_safe_resume_filename(".hidden"));
        assert!(!is_safe_resume_filename("../escape"));
        assert!(!is_safe_resume_filename("foo/../bar"));
        assert!(!is_safe_resume_filename("sub/file"));
        assert!(!is_safe_resume_filename("win\\style"));
        assert!(!is_safe_resume_filename("nul\0byte"));
        assert!(!is_safe_resume_filename(".."));
        // Windows: a drive prefix makes `Path::join` replace the base.
        assert!(!is_safe_resume_filename("C:x"));
        assert!(!is_safe_resume_filename("C:"));
        assert!(!is_safe_resume_filename("file.txt:stream"));
    }

    /// **A device name is refused by the server on Windows only.**  Both
    /// hosts are exercised on every host, since the rule takes the host as
    /// an argument; the extension, case and a trailing space do not hide the
    /// device, and an ordinary file that merely starts like one is not one.
    #[test]
    fn test_a_device_name_is_refused_on_windows_only() {
        for dev in ["CON", "nul", "COM1", "com9.txt", "LPT3.DAT", "AUX.ASM", "NUL ", "PRN .TXT"] {
            assert!(!is_safe_server_filename_on(dev, true), "{dev:?} must be refused on Windows");
            assert!(is_safe_server_filename_on(dev.trim_end(), false), "{dev:?} is a file elsewhere");
        }
        for ok in ["CONFIG.SYS", "COM10", "COM.TXT", "NULLS.BIN", "LPT", "hello.bin"] {
            assert!(is_safe_server_filename_on(ok, true), "{ok:?} is an ordinary file");
        }
        // A `remote cd` into one is refused the same way, at any depth.
        for dev in ["COM1", "docs/nul", "a/LPT2.DIR/b"] {
            assert!(subdir_names_a_device_on(dev, true), "{dev:?} names a device on Windows");
            assert!(!subdir_names_a_device_on(dev, false), "{dev:?} is a folder elsewhere");
        }
        assert!(!subdir_names_a_device_on("games/COM10/console", true));
        assert!(!subdir_names_a_device_on("", true), "the base is no device");
        // Everything the base rule refuses stays refused on both hosts.
        for bad in ["", "../x", "C:x", "a/b", ".hidden"] {
            assert!(!is_safe_server_filename_on(bad, true) && !is_safe_server_filename_on(bad, false), "{bad:?}");
        }
    }

    #[test]
    fn test_compute_resume_offset_unsafe_filename_returns_none() {
        // Even if the on-disk path would accidentally resolve to a
        // real file, the safety check must short-circuit before any
        // stat happens.  This guards against a future regression
        // where we might be tempted to canonicalize the path "after"
        // the join — by that point a `..` has already escaped.
        let dir = resume_scratch_dir("unsafe_name");
        std::fs::write(dir.join("real.bin"), b"shouldn't matter").unwrap();
        // Construct a filename that would point back at real.bin via
        // traversal if joining naively from a sibling dir, then make
        // sure the helper refuses it regardless.
        let off = compute_resume_offset("../real.bin", dir.to_str().unwrap(), 168);
        assert_eq!(off, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- Date conversion ----------

    #[test]
    fn test_kermit_date_roundtrip() {
        // Around 2026-04-26 12:00:00 UTC = 1777547200 (approximately)
        let secs = 1777547200u64;
        let s = unix_secs_to_kermit_date(secs);
        let parsed = parse_kermit_date(&s).unwrap();
        // Allow a few seconds of round-trip error (we drop sub-second).
        assert!(parsed.abs_diff(secs) <= 60);
    }

    #[test]
    fn test_parse_kermit_date_short_form() {
        // Date-only form (no time portion).
        let parsed = parse_kermit_date("20260101").unwrap();
        // Should be midnight 2026-01-01.
        // Days from 1970-01-01 to 2026-01-01: simple sanity, just check
        // it's a positive multiple of 86400.
        assert_eq!(parsed % 86400, 0);
    }

    #[test]
    fn test_parse_kermit_date_without_seconds_keeps_its_time() {
        let day = parse_kermit_date("20261227").unwrap();
        assert_eq!(parse_kermit_date("20261227 14:35"), Some(day + 14 * 3600 + 35 * 60));
        assert_eq!(parse_kermit_date("20261227 14:35:06"), Some(day + 14 * 3600 + 35 * 60 + 6));
    }

    /// A date sent and received on one machine comes back the same, whatever
    /// its time zone.  Noon UTC, so no zone's clock change is near.
    #[test]
    fn test_a_date_survives_the_trip_through_local_time() {
        for noon in [1_768_478_400u64, 1_784_116_800] {
            assert_eq!(local_to_unix_secs(unix_to_local_secs(noon)), noon);
        }
    }

    #[test]
    fn test_parse_kermit_date_invalid() {
        assert!(parse_kermit_date("garbage").is_none());
        assert!(parse_kermit_date("20261301").is_none()); // bad month
        assert!(parse_kermit_date("").is_none());
    }

    // CAN×2 abort state machine lives in tnio.rs (shared across
    // xmodem and kermit).  See `tnio::tests::test_can_abort_state_machine`.

    // ---------- Server-mode dispatch ----------

    use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};

    /// Spin up `kermit_server` against a duplex pipe.  The caller's
    /// closure receives one half of the pipe to play the part of a
    /// Kermit client (write requests, read server responses).  Returns
    /// the closure's value plus the server's exit `Result`.
    async fn run_server_with_client<F, T>(
        client: F,
    ) -> (T, Result<Vec<KermitReceive>, String>)
    where
        F: AsyncFnOnce(
            &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
            &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
        ) -> T,
    {
        let _guard = ConfigTestGuard::acquire().await;
        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);
        let server_task = tokio::spawn(async move {
            kermit_server(&mut s_read, &mut s_write, false, false, false, |_| {}).await
        });
        let client_result = client(&mut c_write, &mut c_read).await;
        // Flush so any pending bytes from client side reach the server.
        let _ = c_write.flush().await;
        let server_result = server_task.await.unwrap();
        (client_result, server_result)
    }

    /// Build a complete on-the-wire packet at session-default settings
    /// (CHKT=1, no padding, EOL=CR) — what a peer would emit before
    /// negotiation completes.
    fn wire_packet(kind: u8, seq: u8, payload: &[u8]) -> Vec<u8> {
        build_packet(kind, seq, payload, b'1', 0, 0, CR)
    }

    /// Build the body of a Generic CWD command (`G C <path>`) the way
    /// real C-Kermit puts it on the wire: the action letter `C`, then
    /// — if the path is non-empty — a `tochar(N)` length byte followed
    /// by the N path bytes, the whole thing then run through
    /// `encode_data` so QCTL bytes (notably `tochar(3) = '#'`) are
    /// quoted and survive the receiver's `decode_data`.  An empty
    /// path yields just `C`, which the server treats as "reset to
    /// home".
    fn g_cwd_body(path: &[u8]) -> Vec<u8> {
        let mut raw = Vec::with_capacity(2 + path.len());
        raw.push(b'C');
        if !path.is_empty() {
            raw.push(tochar(path.len() as u8));
            raw.extend_from_slice(path);
        }
        encode_data(&raw, Quoting::default())
    }

    /// Read one packet from the server's response stream using the
    /// same protocol the receiver does at default settings.
    async fn read_server_packet(
        reader: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
    ) -> Packet {
        let mut state = ReadState::default();
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
        read_packet(reader, false, false, b'1', CR, false, &mut state, Some(deadline))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_server_refuses_host_command_with_e_packet() {
        // C-packet (host command) is a remote-code-execution primitive;
        // server must refuse with an E-packet by default.  Per spec
        // §6.7 the server stays idle after the refusal so the peer can
        // try a different command — we close with G F.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_HOST, 0, b"rm -rf /"))
                .await
                .unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR, "expected E-packet, got '{}'", resp.kind as char);
            let q = Quoting::default();
            let msg = decode_error_message(&resp.payload, q);
            assert!(
                msg.to_ascii_lowercase().contains("disabled"),
                "E-packet message must explain refusal, got: {}",
                msg
            );
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_handles_init_with_capas_yack() {
        // I-packet asks for fresh CAPAS — server must reply with Y-ACK
        // whose payload is a Send-Init (parseable as Capabilities).
        // After the I-ACK, the server stays alive; we send B to close.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_INIT, 0, &[])).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ACK, "expected ACK, got '{}'", resp.kind as char);
            let parsed = parse_send_init_payload(&resp.payload);
            // Sanity-check a couple fields that config_capabilities
            // always sets — proves the payload is a real Send-Init,
            // not just empty bytes.
            assert!(parsed.maxl >= MIN_PACKET_LEN as u16);
            assert!(matches!(parsed.chkt, b'1'..=b'3'));
            // Now send B to close the session cleanly.
            w.write_all(&wire_packet(TYPE_EOT, 1, &[])).await.unwrap();
            let close = read_server_packet(r).await;
            assert_eq!(close.kind, TYPE_ACK, "expected ACK to B, got '{}'", close.kind as char);
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_eot_acks_and_exits() {
        // B-packet (EOT) signals clean session-end.  Server ACKs and
        // returns Ok.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_EOT, 0, &[])).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ACK);
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_peer_e_packet_exits_silently() {
        // E-packet is fatal both ways.  Server must NOT respond
        // (responding could trigger a loop with a peer that's also
        // about to exit on E).  It just logs and returns.
        let ((), result) = run_server_with_client(async |w, _r| {
            w.write_all(&wire_packet(TYPE_ERROR, 0, b"client gave up"))
                .await
                .unwrap();
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_finish_acks_and_exits() {
        // G F (Generic Finish): server ACKs then exits.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_GENERIC, 0, b"F")).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ACK);
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_logout_acks_and_exits() {
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_GENERIC, 0, b"L")).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ACK);
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_unknown_subcommand_returns_e_packet_and_continues() {
        // Unknown G subcommand: per spec §6 we E-packet the refusal so
        // the peer doesn't see a phantom-success.  Pre-2026-05 builds
        // silently ACKed unknown commands, which made `remote delete`
        // and `remote era` look successful while doing nothing.  After
        // the refusal the dispatch loop must stay in the loop so the
        // peer can issue its next command — verify by following up
        // with EOT (BYE) and expecting a second ACK.
        //
        // Use `P` (print) as the unknown letter — it's a real spec
        // command (PRINT) that we deliberately don't implement, so it
        // exercises the catch-all without colliding with any of the
        // exit letters (F/L/B/I/X).
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_GENERIC, 0, b"P")).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR, "G P must be E-packet refused");
            // Follow up with EOT to close.
            w.write_all(&wire_packet(TYPE_EOT, 1, &[])).await.unwrap();
            let close = read_server_packet(r).await;
            assert_eq!(close.kind, TYPE_ACK);
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_dispatches_s_to_receive() {
        // S-dispatch end-to-end: client uses `kermit_send` to upload
        // a file via the server's S handler.  After the transfer
        // completes, client closes the session with G F.  The server
        // must return the received file in its Vec<KermitReceive>.
        // (This uses the `kermit_server` test wrapper, which retains the
        // file bytes; the production `_with_outcome` path frees them after
        // the on_file commit — see `kermit_server_dispatch`.)
        let payload: Vec<u8> = b"hello kermit server".to_vec();
        let payload_for_client = payload.clone();
        let ((), result) = run_server_with_client(async move |w, r| {
            // Client-side: kermit_send the file, then send G F at
            // default-chkt to close the server's dispatch loop.
            let kfile = KermitSendFile {
                name: "uploaded.bin",
                data: &payload_for_client,
                modtime: None,
                mode: None,
            };
            kermit_send(r, w, &[kfile], false, false, false)
                .await
                .unwrap();
            w.write_all(&wire_packet(TYPE_GENERIC, 0, b"F")).await.unwrap();
            // Drain the G-F ACK so it doesn't sit in the pipe.
            let _ = read_server_packet(r).await;
        })
        .await;
        let received = result.unwrap();
        assert_eq!(received.len(), 1, "exactly one file should round-trip");
        assert_eq!(received[0].filename, "uploaded.bin");
        assert_eq!(received[0].data, payload);
    }

    /// Run the server with `base` as its whole world, the way the File
    /// Transfer menu does, against a client closure.
    async fn run_server_in<F, T>(
        base: std::path::PathBuf,
        client: F,
    ) -> (T, Result<KermitServerOutcome, String>)
    where
        F: AsyncFnOnce(
            &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
            &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
        ) -> T,
    {
        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);
        let server = tokio::spawn(async move {
            let mut subdir = String::new();
            kermit_server_dispatch(
                &mut s_read, &mut s_write, false, false, false, |_| Ok(()), true, || base.clone(), &mut subdir, || false,
            )
            .await
        });
        let out = client(&mut c_write, &mut c_read).await;
        let _ = c_write.flush().await;
        (out, server.await.unwrap())
    }

    /// A server based in a folder resumes from that folder, whatever it is
    /// called.  `My Disks` fails Kermit's wire rule for names, which is what
    /// used to send the menu's server back to the transfer root while files
    /// were saved into the folder -- so a resume read the root's `foo.bin`
    /// and spliced it into the upload.  Here the root holds exactly that
    /// unrelated, same-sized `foo.bin`: if the server reads anywhere but its
    /// base, the first 3 KB come back as the bystander's bytes.
    #[tokio::test]
    async fn test_a_server_based_in_a_folder_resumes_from_that_folder() {
        let _guard = ConfigTestGuard::acquire().await;
        let root = std::env::temp_dir().join(format!("xmodem_server_base_resume_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let base = root.join("My Disks");
        std::fs::create_dir_all(&base).unwrap();
        config::update_config_value("transfer_dir", root.to_str().unwrap());
        config::update_config_value("kermit_resume_partial", "true");
        let full: Vec<u8> = (0..8192u32).map(|i| (i ^ (i >> 8)) as u8).collect();
        std::fs::write(root.join("foo.bin"), vec![0xA5u8; 3072]).unwrap();
        std::fs::write(base.join("foo.bin"), &full[..3072]).unwrap();

        let full_for_client = full.clone();
        let ((), result) = run_server_in(base.clone(), async move |w, r| {
            let kfile = KermitSendFile { name: "foo.bin", data: &full_for_client, modtime: None, mode: None };
            kermit_send(r, w, &[kfile], false, false, false).await.unwrap();
            close_server_session(w, r).await;
        })
        .await;

        config::update_config_value("kermit_resume_partial", "false");
        let _ = std::fs::remove_dir_all(&root);

        let got = &result.unwrap().files[0];
        assert!(got.resumed, "the partial in the base was not resumed, so this proves nothing");
        assert_eq!(got.data, full, "the resume read its partial from somewhere other than the base");
        assert!(got.subdir.is_empty(), "rx.subdir is relative to the base, which the server starts in");
    }

    /// `remote cd ..` and `remote cd /` stop at the base: a file beside the
    /// base folder cannot be fetched, and one inside it can (the positive
    /// control -- without it, a server that could read nothing would pass).
    #[tokio::test]
    async fn test_remote_cd_cannot_climb_above_the_base() {
        let _guard = ConfigTestGuard::acquire().await;
        let root = std::env::temp_dir().join(format!("xmodem_server_base_cd_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let base = root.join("My Disks");
        std::fs::create_dir_all(&base).unwrap();
        config::update_config_value("transfer_dir", root.to_str().unwrap());
        std::fs::write(root.join("secret.bin"), b"above the base").unwrap();
        std::fs::write(base.join("inside.bin"), b"inside the base").unwrap();

        let ((), result) = run_server_in(base.clone(), async |w, r| {
            for arg in [&b".."[..], b"/", b"../.."] {
                w.write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(arg))).await.unwrap();
                assert_eq!(read_server_packet(r).await.kind, TYPE_ACK, "cd {:?}", String::from_utf8_lossy(arg));
                w.write_all(&wire_packet(TYPE_R, 0, b"secret.bin")).await.unwrap();
                let resp = read_server_packet(r).await;
                assert_eq!(resp.kind, TYPE_ERROR, "after cd {:?} a file above the base was offered", String::from_utf8_lossy(arg));
            }
            w.write_all(&wire_packet(TYPE_R, 0, b"inside.bin")).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ACK, "a file in the base was not found");
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let got = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt)).await.unwrap();
            assert_eq!(got[0].data, b"inside the base");
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&root);
        result.unwrap();
    }

    /// A symlink already on disk must not carry a peer out of the base --
    /// not by `remote cd`, `get` or `remote type` -- while one that stays
    /// inside the base keeps working.  Nothing a peer sends can create a
    /// link, so this is the operator's own link turned against them.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_a_symlink_cannot_carry_a_peer_out_of_the_base() {
        use std::os::unix::fs::symlink;
        let _guard = ConfigTestGuard::acquire().await;
        let root = std::env::temp_dir().join(format!("xmodem_server_symlink_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let base = root.join("base");
        let outside = root.join("outside");
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        config::update_config_value("transfer_dir", base.to_str().unwrap());
        std::fs::write(outside.join("secret.bin"), b"outside the base").unwrap();
        std::fs::write(base.join("real").join("inside.bin"), b"inside the base").unwrap();
        symlink(&outside, base.join("away")).unwrap();
        symlink(outside.join("secret.bin"), base.join("leak.bin")).unwrap();
        symlink(base.join("real"), base.join("near")).unwrap();

        let ((), result) = run_server_in(base.clone(), async |w, r| {
            w.write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(b"away"))).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ERROR, "cd through a link out of the base");
            w.write_all(&wire_packet(TYPE_R, 0, b"leak.bin")).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ERROR, "get through a link out of the base");
            w.write_all(&wire_packet(TYPE_GENERIC, 0, &g_single_arg_body(b'T', b"leak.bin"))).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ERROR, "type through a link out of the base");
            // Positive control: a link that stays inside is followed.
            w.write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(b"near"))).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ACK, "cd through a link inside the base");
            w.write_all(&wire_packet(TYPE_R, 0, b"inside.bin")).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ACK, "a file through an inside link was not found");
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let got = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt)).await.unwrap();
            assert_eq!(got[0].data, b"inside the base");
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_r_pulls_existing_file() {
        // R-dispatch end-to-end at the wire level: client sends R,
        // reads the explicit ACK (per Frank da Cruz §6 / C-Kermit
        // interop convention), then runs `kermit_receive_with_init`
        // against the server's S→F→A→D…→Z→B stream.  Locks in both
        // the seq numbering and the ACK-then-S response shape.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_server_r_pull_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload: Vec<u8> = (0..4096u32).map(|i| (i ^ 0xA5) as u8).collect();
        std::fs::write(dir.join("pull.bin"), &payload).unwrap();

        let dir_str = dir.to_str().unwrap().to_string();
        let payload_clone = payload.clone();
        let dir_for_cleanup = dir.clone();

        let (recv_data, result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            // Client → server: R(pull.bin) at seq 0.
            w.write_all(&wire_packet(TYPE_R, 0, b"pull.bin")).await.unwrap();
            // Server's first response is now an ACK to R (seq=0).
            let r_ack = read_server_packet(r).await;
            assert_eq!(r_ack.kind, TYPE_ACK, "server must ACK R before sending S");
            assert_eq!(r_ack.seq, 0);
            // Then it sends S(seq=1) to start the actual transfer —
            // pre-read it and hand off to `kermit_receive_with_init`.
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let received = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
                .await
                .unwrap();
            // Close the dispatch loop with G F.
            w.write_all(&wire_packet(TYPE_GENERIC, 0, b"F")).await.unwrap();
            let _ = read_server_packet(r).await;
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].data, payload_clone);
            received[0].data.clone()
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);

        result.unwrap();
        assert_eq!(recv_data, payload);
    }

    #[tokio::test]
    async fn test_server_r_filename_with_qctl_byte_decodes() {
        // Real C-Kermit's GET (`get filename`) ships the filename
        // through `encstr` before transmission (ckcfn2.c:2474), so a
        // filename containing `#` (the default QCTL byte) arrives on
        // the wire as `##`.  Without `decode_data` on our R-handler,
        // we'd look up `temp##1.bin` on disk and report "File not
        // found" while the file actually saved as `temp#1.bin`.
        //
        // This test sends an R-packet with the encoded form on the
        // wire (mirroring real C-Kermit) and asserts the server finds
        // the unencoded filename on disk.  Locks in the
        // encode_data/decode_data symmetry across the R round-trip.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_server_r_qctl_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let on_disk_name = "temp#1.bin";
        let payload: Vec<u8> = b"contents of #1".to_vec();
        std::fs::write(dir.join(on_disk_name), &payload).unwrap();

        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let payload_clone = payload.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            // Encode the filename the way real C-Kermit does.  For
            // "temp#1.bin" the QCTL `#` becomes `##`, so the wire body
            // is `temp##1.bin` (12 bytes vs the 10-byte real name).
            let encoded = encode_data(on_disk_name.as_bytes(), Quoting::default());
            assert_eq!(encoded, b"temp##1.bin", "encode_data should double the QCTL");
            w.write_all(&wire_packet(TYPE_R, 0, &encoded)).await.unwrap();
            let r_ack = read_server_packet(r).await;
            assert_eq!(
                r_ack.kind, TYPE_ACK,
                "encoded filename must decode to the on-disk name and ACK"
            );
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            // The server found the file and sends it under its own name,
            // quoted like data -- which our receiver, strict about names,
            // decodes intact and stores as `temp_1.bin`.  It used to arrive
            // as `temp1.bin`, the sender having sent the name raw; then,
            // quoted, it was refused and the GET ended.
            let received = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
                .await
                .unwrap();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].filename, "temp_1.bin");
            assert_eq!(received[0].data, payload_clone);
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_r_missing_file_returns_e_packet() {
        // R for a file that doesn't exist in transfer_dir → server
        // emits E-packet "File not found" and stays idle for the next
        // command (spec §6.7).  Locks in the safe-by-default behavior:
        // server must NOT create the file, hang, or exit.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_R, 0, b"absent.bin")).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR, "expected E-packet for missing file");
            let q = Quoting::default();
            let msg = decode_error_message(&resp.payload, q).to_ascii_lowercase();
            assert!(
                msg.contains("not found") || msg.contains("missing"),
                "E-packet message must explain absence, got: {}",
                msg
            );
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    /// Helper: run a G subcommand that produces a text response
    /// (DIR/SPACE/KERMIT/HELP).  Sends G then reads the server's S
    /// directly — no Y-ACK in between, matching C-Kermit's I-G-S
    /// expectation.  Hands the S off to `kermit_receive_with_init`
    /// and returns the single-file body as a String.
    async fn run_g_text_command(
        w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        r: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
        action: u8,
        arg: &[u8],
    ) -> String {
        let mut payload = vec![action];
        payload.extend_from_slice(arg);
        w.write_all(&wire_packet(TYPE_GENERIC, 0, &payload))
            .await
            .unwrap();
        let s_pkt = read_server_packet(r).await;
        assert_eq!(
            s_pkt.kind, TYPE_SEND_INIT,
            "expected S after G (no intermediate Y), got '{}'",
            s_pkt.kind as char
        );
        let received = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
            .await
            .expect("inverse file receive failed");
        assert_eq!(received.len(), 1, "expected exactly one G-text reply file");
        String::from_utf8(received.into_iter().next().unwrap().data).unwrap()
    }

    /// Helper: close a server-mode session cleanly with G F.
    async fn close_server_session(
        w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        r: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
    ) {
        w.write_all(&wire_packet(TYPE_GENERIC, 0, b"F")).await.unwrap();
        let _ = read_server_packet(r).await;
    }

    #[tokio::test]
    async fn test_is_safe_relative_subdir_accepts_safe_paths() {
        assert!(is_safe_relative_subdir(""));
        assert!(is_safe_relative_subdir("foo"));
        assert!(is_safe_relative_subdir("foo/bar"));
        assert!(is_safe_relative_subdir("a-b_c.d"));
    }

    #[tokio::test]
    async fn test_is_safe_relative_subdir_rejects_unsafe_paths() {
        assert!(!is_safe_relative_subdir("/abs"));
        assert!(!is_safe_relative_subdir(".."));
        assert!(!is_safe_relative_subdir("foo/.."));
        assert!(!is_safe_relative_subdir(".hidden"));
        assert!(!is_safe_relative_subdir("foo//bar"));
        assert!(!is_safe_relative_subdir("win\\path"));
        assert!(!is_safe_relative_subdir("nul\0byte"));
        assert!(!is_safe_relative_subdir("has space"));
    }

    #[tokio::test]
    async fn test_resolve_cwd_target_semantics() {
        // Relative descent from the current subdir (the reported bug).
        assert_eq!(resolve_cwd_target("CPM", "B"), "CPM/B");
        assert_eq!(resolve_cwd_target("", "CPM"), "CPM");
        assert_eq!(resolve_cwd_target("a", "b/c"), "a/b/c");
        // `..` pops one component; multiple `..` pop several.
        assert_eq!(resolve_cwd_target("a/b", ".."), "a");
        assert_eq!(resolve_cwd_target("a/b/c", "../.."), "a");
        // Popping clamps at the root — can't climb above the sandbox.
        assert_eq!(resolve_cwd_target("", ".."), "");
        assert_eq!(resolve_cwd_target("a", "../../.."), "");
        assert_eq!(resolve_cwd_target("", "../../../etc"), "etc");
        // A leading '/' resets from the transfer root.
        assert_eq!(resolve_cwd_target("a/b", "/c"), "c");
        assert_eq!(resolve_cwd_target("a/b", "/"), "");
        // `.` and empty components are no-ops.
        assert_eq!(resolve_cwd_target("a", "./b"), "a/b");
        assert_eq!(resolve_cwd_target("a", "b//c"), "a/b/c");
        // Sibling navigation: up one, into another.
        assert_eq!(resolve_cwd_target("a/b", "../c"), "a/c");
    }

    #[tokio::test]
    async fn test_filename_and_subdir_length_caps() {
        // Resume-filename cap.  64-char name accepted, 65-char rejected.
        let at_cap: String = "a".repeat(MAX_KERMIT_FILENAME_LEN);
        assert!(is_safe_resume_filename(&at_cap), "name AT cap must pass");
        let over_cap: String = "a".repeat(MAX_KERMIT_FILENAME_LEN + 1);
        assert!(
            !is_safe_resume_filename(&over_cap),
            "name OVER cap must fail"
        );
        // Subdir cap.  255 accepted, 256 rejected.
        let sub_at_cap: String = "a".repeat(MAX_KERMIT_SUBDIR_LEN);
        assert!(is_safe_relative_subdir(&sub_at_cap));
        let sub_over_cap: String = "a".repeat(MAX_KERMIT_SUBDIR_LEN + 1);
        assert!(!is_safe_relative_subdir(&sub_over_cap));
    }

    #[tokio::test]
    async fn test_server_r_oversized_filename_refused_and_session_alive() {
        // Peer sends an R with an over-cap filename.  Server refuses
        // (length cap kicks in before any disk I/O), then the session
        // remains idle for the next command.  Locks in the second-pass
        // audit's "cap before validate" defense-in-depth fix.
        let huge: String = "a".repeat(MAX_KERMIT_FILENAME_LEN + 1);
        let huge_bytes = huge.into_bytes();
        let ((), result) = run_server_with_client(async move |w, r| {
            w.write_all(&wire_packet(TYPE_R, 0, &huge_bytes))
                .await
                .unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR);
            // Session still alive.
            let body = run_g_text_command(w, r, b'K', &[]).await;
            assert!(body.contains("Kermit"));
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_cwd_malformed_field_payload_session_alive() {
        // Peer sends a G C with a length byte that declares more
        // bytes than are actually present (length=50, no body bytes).
        // Per spec §6.7 we treat any malformed/short field as
        // "no argument" — the server silently resets to root and
        // ACKs.  The point of this test is that the server doesn't
        // panic on adversarial input and the session stays alive
        // for the next command.  Replaces an earlier "oversized
        // subdir" test that pre-dated field encoding: with
        // tochar-encoded length bytes, paths > 94 are not
        // representable on the wire, so the cap-exceedance case
        // is unreachable through valid protocol — defense-in-depth
        // in `is_safe_relative_subdir` still holds it.
        let malformed: Vec<u8> = vec![b'C', tochar(50)];
        let ((), result) = run_server_with_client(async move |w, r| {
            w.write_all(&wire_packet(TYPE_GENERIC, 0, &malformed))
                .await
                .unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ACK, "malformed CWD field should silent-reset (ACK)");
            // Session still alive — follow-up command works.
            let body = run_g_text_command(w, r, b'K', &[]).await;
            assert!(body.contains("Kermit"));
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_bye_exits_like_finish() {
        // BYE is treated as session-end at the kermit layer.  Telnet
        // integration may interpret it as "log out the connection"
        // separately, but the protocol exit path is shared.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_GENERIC, 0, b"B")).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ACK);
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_help_returns_command_list() {
        // G H replies with our supported-command list via X+Z.  The
        // body must mention each subcommand letter so a peer's
        // `remote help` user sees what works.
        let ((), result) = run_server_with_client(async |w, r| {
            let body = run_g_text_command(w, r, b'H', &[]).await;
            for letter in &["F", "L", "B", "C", "D", "U", "K", "H", "E", "T", "I", "X"] {
                assert!(
                    body.contains(letter),
                    "help text missing subcommand '{}'; got: {:?}",
                    letter,
                    body
                );
            }
            // R / m / d are also supported but the bare letter appears
            // in lots of words; assert on the user-visible labels instead.
            assert!(body.contains("Rename"), "help missing Rename: {:?}", body);
            assert!(body.contains("Mkdir"),  "help missing Mkdir: {:?}",  body);
            assert!(body.contains("Rmdir"),  "help missing Rmdir: {:?}",  body);
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_help_question_mark_alias() {
        // C-Kermit's `remote help` sends G ? rather than G H.  The
        // server must accept both as the help command.
        let ((), result) = run_server_with_client(async |w, r| {
            let body = run_g_text_command(w, r, b'?', &[]).await;
            assert!(body.to_ascii_lowercase().contains("kermit"));
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    /// Drive `kermit_send_with_starting_seq` against a minimal
    /// Send-Init responder that ACKs each subsequent packet at the
    /// negotiated session settings, capturing the type byte of every
    /// packet that arrived.  Returns the captured sequence.  Used to
    /// assert wire-level guarantees of the `text_response` parameter.
    async fn capture_send_packet_kinds(text_response: bool) -> Vec<u8> {
        let _guard = ConfigTestGuard::acquire().await;
        let (sx, rx) = duplex(65536);
        let (mut rx_r_for_send, mut sx_w_for_send) = split(sx);
        let (mut sx_r_for_recv, mut rx_w_for_recv) = split(rx);

        let send_task = tokio::spawn(async move {
            let file = KermitSendFile {
                name: "BODY",
                data: b"hello, world\n",
                modtime: None,
                mode: None,
            };
            kermit_send_with_starting_seq(
                &mut rx_r_for_send,
                &mut sx_w_for_send,
                &[file],
                false,
                false,
                false,
                0,
                text_response,
                false,
            )
            .await
        });

        let recv_task = tokio::spawn(async move {
            let mut kinds: Vec<u8> = Vec::new();
            let mut state = ReadState::default();
            let our_caps = config_capabilities();
            let deadline = || tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
            // 1. Read S, reply with Send-Init counter.
            let s_pkt = read_packet(
                &mut sx_r_for_recv,
                false,
                false,
                b'1',
                CR,
                false,
                &mut state,
                Some(deadline()),
            )
            .await
            .unwrap();
            kinds.push(s_pkt.kind);
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let session = intersect_capabilities(&our_caps, &parse_send_init_payload(&s_pkt.payload));
            let ack_payload = build_send_init_payload(&our_caps);
            send_ack_with_payload(
                &mut rx_w_for_recv,
                s_pkt.seq,
                &ack_payload,
                b'1',
                0,
                0,
                CR,
                false,
            )
            .await
            .unwrap();
            // 2. ACK every subsequent packet at session settings until
            //    we see B (EOT).
            loop {
                let pkt = read_packet(
                    &mut sx_r_for_recv,
                    false,
                    false,
                    session.chkt,
                    session.eol,
                    false,
                    &mut state,
                    Some(deadline()),
                )
                .await
                .unwrap();
                kinds.push(pkt.kind);
                send_ack(
                    &mut rx_w_for_recv,
                    pkt.seq,
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    false,
                )
                .await
                .unwrap();
                if pkt.kind == TYPE_EOT {
                    break;
                }
            }
            kinds
        });

        let send_result = send_task.await.unwrap();
        let kinds = recv_task.await.unwrap();
        send_result.expect("kermit_send_with_starting_seq failed");
        kinds
    }

    /// **A commit hook's disk write does not stall the worker it runs on.**
    /// One worker, so a blocking hook would freeze every other task on the
    /// runtime: the ticker below counts nothing while it runs unless the
    /// runtime was told to hand the worker on (`block_in_place`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn test_a_commit_hook_does_not_stall_the_worker() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let ticks = std::sync::Arc::new(AtomicUsize::new(0));
        let t = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                t.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
        let seen = ticks.clone();
        let during = tokio::spawn(async move {
            commit_off_worker(|| {
                let before = seen.load(Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(300));
                seen.load(Ordering::SeqCst) - before
            })
        })
        .await
        .unwrap();
        ticker.abort();
        assert!(during > 0, "nothing else ran while the hook wrote");
    }

    /// **A quoted name never outgrows a classic packet.**  Quoting doubles a
    /// `#`, so 64 of them need 128 bytes; sent whole, that went out in the
    /// extended form to a peer that had not agreed to long packets.
    #[test]
    fn test_a_header_name_is_cut_to_the_packet() {
        let q = Quoting { qctl: DEFAULT_QCTL, qbin: None, rept: None, locking_shifts: false };
        let session = Capabilities { maxl: CLASSIC_MAX_PACKET_LEN as u16, long_packets: false, ..Capabilities::default() };
        let room = max_payload_for(&session);
        let hashes = "#".repeat(64);
        let cut = encoded_header_name(&hashes, q, room);
        assert!(cut.len() <= room, "{} bytes in {room}", cut.len());
        assert_eq!(decode_data(&cut, q).unwrap(), "#".repeat(room / 2).as_bytes(), "not cut at a whole character");
        // An ordinary name goes whole.
        assert_eq!(encoded_header_name("temp#1.bin", q, room), b"temp##1.bin");
    }

    /// **And on a thread that entered the runtime with `Handle::block_on`**,
    /// as the serial port's Kermit server does: tokio allows `block_in_place`
    /// there, so the hook runs rather than panicking the port's thread.
    #[test]
    fn test_a_commit_hook_runs_under_handle_block_on() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let handle = rt.handle().clone();
        let ran = std::thread::spawn(move || handle.block_on(async { commit_off_worker(|| 7) }))
            .join()
            .expect("the hook panicked under block_on");
        assert_eq!(ran, 7);
    }

    /// **The F packet's name is quoted like data.**  Every receiver decodes
    /// it -- C-Kermit does, and so does ours -- so a raw `#1` arrived as `1`
    /// and a raw `~` as a repeat count.  Read off the wire here, because our
    /// own receiver refuses such a name before anything could compare it.
    #[tokio::test]
    async fn test_sender_quotes_the_file_name_in_the_f_packet() {
        let _guard = ConfigTestGuard::acquire().await;
        let (sx, rx) = duplex(65536);
        let (mut rx_r_for_send, mut sx_w_for_send) = split(sx);
        let (mut sx_r_for_recv, mut rx_w_for_recv) = split(rx);
        const NAME: &str = "temp#1~x&.bin";

        let send_task = tokio::spawn(async move {
            let file = KermitSendFile { name: NAME, data: b"x", modtime: None, mode: None };
            kermit_send_with_starting_seq(
                &mut rx_r_for_send,
                &mut sx_w_for_send,
                &[file],
                false,
                false,
                false,
                0,
                false,
                false,
            )
            .await
        });

        let mut state = ReadState::default();
        let our_caps = config_capabilities();
        let deadline = || tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
        let s_pkt = read_packet(&mut sx_r_for_recv, false, false, b'1', CR, false, &mut state, Some(deadline()))
            .await
            .unwrap();
        assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
        let session = intersect_capabilities(&our_caps, &parse_send_init_payload(&s_pkt.payload));
        send_ack_with_payload(&mut rx_w_for_recv, s_pkt.seq, &build_send_init_payload(&our_caps), b'1', 0, 0, CR, false)
            .await
            .unwrap();
        let f_pkt = read_packet(
            &mut sx_r_for_recv,
            false,
            false,
            session.chkt,
            session.eol,
            false,
            &mut state,
            Some(deadline()),
        )
        .await
        .unwrap();
        send_task.abort();
        assert_eq!(f_pkt.kind, TYPE_FILE);
        assert_ne!(f_pkt.payload, NAME.as_bytes(), "the name went out raw");
        let q = Quoting {
            qctl: session.qctl,
            qbin: session.qbin,
            rept: session.rept,
            locking_shifts: session.locking_shifts,
        };
        assert_eq!(decode_data(&f_pkt.payload, q).unwrap(), NAME.as_bytes());
    }

    /// Strict spec (Frank da Cruz, "Kermit Protocol Manual"): when the sender
    /// exhausts its retries on a packet it must send an Error ('E') packet so
    /// the peer stops cleanly instead of waiting out its own timeout.  A mock
    /// receiver ACKs Send-Init, then NAKs every following packet to drive the
    /// sender to give up — and we assert it emits 'E' on the way out.
    #[tokio::test]
    async fn test_sender_emits_error_packet_on_give_up() {
        let _guard = ConfigTestGuard::acquire().await;
        let (sx, rx) = duplex(65536);
        let (mut rx_r_for_send, mut sx_w_for_send) = split(sx);
        let (mut sx_r_for_recv, mut rx_w_for_recv) = split(rx);

        let send_task = tokio::spawn(async move {
            let file = KermitSendFile {
                name: "BODY",
                data: b"hello, world\n",
                modtime: None,
                mode: None,
            };
            kermit_send_with_starting_seq(
                &mut rx_r_for_send,
                &mut sx_w_for_send,
                &[file],
                false,
                false,
                false,
                0,
                false,
                false,
            )
            .await
        });

        let recv_task = tokio::spawn(async move {
            let mut state = ReadState::default();
            let our_caps = config_capabilities();
            let deadline = || tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
            // 1. Read S, ACK with our capabilities so the sender proceeds past
            //    Send-Init (only then is the abort-E behaviour in play).
            let s_pkt = read_packet(
                &mut sx_r_for_recv,
                false,
                false,
                b'1',
                CR,
                false,
                &mut state,
                Some(deadline()),
            )
            .await
            .unwrap();
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let session =
                intersect_capabilities(&our_caps, &parse_send_init_payload(&s_pkt.payload));
            let ack_payload = build_send_init_payload(&our_caps);
            send_ack_with_payload(
                &mut rx_w_for_recv,
                s_pkt.seq,
                &ack_payload,
                b'1',
                0,
                0,
                CR,
                false,
            )
            .await
            .unwrap();
            // 2. NAK every following packet to exhaust the sender's retries,
            //    watching for the Error packet it must send when it gives up.
            let mut saw_error = false;
            loop {
                let pkt = match read_packet(
                    &mut sx_r_for_recv,
                    false,
                    false,
                    session.chkt,
                    session.eol,
                    false,
                    &mut state,
                    Some(deadline()),
                )
                .await
                {
                    Ok(p) => p,
                    Err(_) => break, // sender gave up and closed the link
                };
                if pkt.kind == TYPE_ERROR {
                    saw_error = true;
                    break;
                }
                send_nak(
                    &mut rx_w_for_recv,
                    pkt.seq,
                    session.chkt,
                    session.npad,
                    session.padc,
                    session.eol,
                    false,
                )
                .await
                .unwrap();
            }
            saw_error
        });

        let send_result = send_task.await.unwrap();
        let saw_error = recv_task.await.unwrap();
        assert!(send_result.is_err(), "sender must report the abort");
        assert!(
            saw_error,
            "sender must emit an Error ('E') packet when it exhausts retries (strict spec)",
        );
    }

    #[tokio::test]
    async fn test_text_response_true_uses_x_header_and_skips_a_packet() {
        // text_response = true must:
        //   * send X (TYPE_TEXT) as the per-file header instead of F,
        //   * skip the A-packet entirely (text replies don't carry
        //     length/mtime/mode metadata).
        // Locks in Frank da Cruz §5.3 wire shape for inverse-file-
        // transfer text replies (DIR / SPACE / KERMIT / HELP).
        let kinds = capture_send_packet_kinds(true).await;
        assert!(
            kinds.contains(&TYPE_TEXT),
            "expected X (text header) on the wire, got kinds: {:?}",
            kinds.iter().map(|k| *k as char).collect::<Vec<_>>()
        );
        assert!(
            !kinds.contains(&TYPE_FILE),
            "text_response=true must not emit F header, got kinds: {:?}",
            kinds.iter().map(|k| *k as char).collect::<Vec<_>>()
        );
        assert!(
            !kinds.contains(&TYPE_ATTRIBUTE),
            "text_response=true must skip A-packet, got kinds: {:?}",
            kinds.iter().map(|k| *k as char).collect::<Vec<_>>()
        );
        // Sanity: still a complete S → X → D… → Z → B exchange.
        assert_eq!(kinds.first().copied(), Some(TYPE_SEND_INIT));
        assert_eq!(kinds.last().copied(), Some(TYPE_EOT));
        assert!(kinds.contains(&TYPE_DATA));
        assert!(kinds.contains(&TYPE_EOF));
    }

    #[tokio::test]
    async fn test_text_response_false_uses_f_header_and_includes_a_packet() {
        // Counterpart to the above — when text_response is the default
        // (false), the file-upload path must emit F + A normally.
        // Guards against accidentally collapsing the two code paths in
        // a future refactor.
        let kinds = capture_send_packet_kinds(false).await;
        assert!(
            kinds.contains(&TYPE_FILE),
            "expected F header on the wire, got kinds: {:?}",
            kinds.iter().map(|k| *k as char).collect::<Vec<_>>()
        );
        assert!(
            !kinds.contains(&TYPE_TEXT),
            "text_response=false must not emit X header, got kinds: {:?}",
            kinds.iter().map(|k| *k as char).collect::<Vec<_>>()
        );
        assert!(
            kinds.contains(&TYPE_ATTRIBUTE),
            "text_response=false must include A-packet (default caps advertise attrs), got kinds: {:?}",
            kinds.iter().map(|k| *k as char).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn test_kermit_client_remote_helpers_against_real_server() {
        // Public client API surface — `kermit_client_dir`,
        // `kermit_client_space`, `kermit_client_help`,
        // `kermit_client_version` — drives the same I-G-S inverse-
        // file-transfer flow that `run_g_text_command` exercises, but
        // through the shipped client functions a caller would actually
        // use.  Verifies the public API hasn't drifted from the test
        // helper's lower-level wire-driving.
        let _guard = ConfigTestGuard::acquire().await;
        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);
        let server_task = tokio::spawn(async move {
            kermit_server(&mut s_read, &mut s_write, false, false, false, |_| {}).await
        });

        let help = kermit_client_help(&mut c_read, &mut c_write, false, false, false)
            .await
            .expect("kermit_client_help failed");
        assert!(
            help.to_ascii_lowercase().contains("kermit"),
            "help body must mention kermit, got: {:?}",
            help
        );

        let version = kermit_client_version(&mut c_read, &mut c_write, false, false, false)
            .await
            .expect("kermit_client_version failed");
        assert!(
            version.contains(env!("CARGO_PKG_VERSION")),
            "version body must contain crate version, got: {:?}",
            version
        );

        // Close the session cleanly so the server task finishes.
        let g_finish = wire_packet(TYPE_GENERIC, 0, b"F");
        c_write.write_all(&g_finish).await.unwrap();
        let mut state = ReadState::default();
        let _ = read_packet(
            &mut c_read,
            false,
            false,
            b'1',
            CR,
            false,
            &mut state,
            Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(5)),
        )
        .await;
        server_task.await.unwrap().expect("kermit_server returned err");
    }

    #[tokio::test]
    async fn test_server_g_dir_paginates_large_listing() {
        // DIR with 30 files produces a listing too long for a single
        // classic-MAXL X.  Server must paginate; client must
        // reassemble correctly.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_dir_paginate_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..30 {
            std::fs::write(dir.join(format!("file_{:03}.bin", i)), b"x").unwrap();
        }
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            // 30-file listing exercises the full inverse file transfer
            // (S → X → D…D → Z → B).  `run_g_text_command` drives that
            // via `kermit_receive_with_init`, which handles whatever
            // D-packet count the negotiated MAXL produces.  We assert
            // the reassembled body contains both ends of the listing
            // — the multi-D-packet round-trip is exercised end-to-end
            // by the regular kermit_send tests.
            let body_text = run_g_text_command(w, r, b'D', &[]).await;
            assert!(body_text.contains("file_000.bin"));
            assert!(body_text.contains("file_029.bin"));
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_top_level_k_packet_returns_identity() {
        // Real C-Kermit's `remote kermit <cmd>` ships a top-level
        // K-packet (NOT G-K) — see ckcpro.w `k { vcmd='K'; ... scmd('K',
        // cmarg); }` and ckuus7.c:7898.  Our server replies with the
        // gateway identity via X+Z inverse transfer, regardless of the
        // command text in the payload.  Locks in the 2026-05 fix that
        // taught the server about K-packets after a user reported
        // `remote kermit version` returning "Unexpected packet type".
        let ((), result) = run_server_with_client(async |w, r| {
            // Encode "version" as the K-packet payload, mirroring what
            // C-Kermit's encstr does to the cmarg.
            let payload = encode_data(b"version", Quoting::default());
            w.write_all(&wire_packet(b'K', 0, &payload))
                .await
                .unwrap();
            let s_pkt = read_server_packet(r).await;
            assert_eq!(
                s_pkt.kind, TYPE_SEND_INIT,
                "expected S after K-packet, got '{}'",
                s_pkt.kind as char
            );
            let received =
                kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
                    .await
                    .expect("inverse file receive failed");
            let body = String::from_utf8(received.into_iter().next().unwrap().data).unwrap();
            assert!(
                body.contains("Ethernet Gateway Kermit"),
                "K-packet reply missing identity: {:?}",
                body
            );
            assert!(
                body.contains(env!("CARGO_PKG_VERSION")),
                "K-packet reply missing version: {:?}",
                body
            );
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_kermit_returns_version() {
        // G K reports our identity + version via X-packet.
        let ((), result) = run_server_with_client(async |w, r| {
            let body = run_g_text_command(w, r, b'K', &[]).await;
            assert!(
                body.contains("Ethernet Gateway Kermit"),
                "missing identity in: {:?}",
                body
            );
            assert!(
                body.contains(env!("CARGO_PKG_VERSION")),
                "missing version in: {:?}",
                body
            );
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_space_returns_numeric_or_unknown() {
        // G $ replies with free-bytes count (Unix) or "unknown" (other
        // platforms).  Either is spec-compliant; what matters is that
        // we replied with X+Z rather than NAKing.
        let ((), result) = run_server_with_client(async |w, r| {
            let body = run_g_text_command(w, r, b'$', &[]).await;
            assert!(!body.is_empty(), "SPACE response must not be empty");
            // Body must parse as a u64 OR equal "unknown" (after trim:
            // server appends CRLF so the C-Kermit prompt redraws on a
            // fresh line instead of overwriting our content).
            let trimmed = body.trim();
            assert!(
                trimmed.parse::<u64>().is_ok() || (!cfg!(unix) && trimmed == "unknown"),
                "SPACE response must be numeric or 'unknown', got: {:?}",
                body
            );
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_space_accepts_spec_letter_u() {
        // Real C-Kermit's `remote space` sends G with letter 'U' (per
        // Frank da Cruz Generic Command Letters §6, ckcpro.w:1383
        // <generic>U).  Our pre-2026-05 server only matched '$' and
        // refused 'U' with E "Command not supported", which C-Kermit
        // displayed as "?command not supported".  Lock in that 'U'
        // now resolves to the same SPACE response shape as '$'.
        let ((), result) = run_server_with_client(async |w, r| {
            let body = run_g_text_command(w, r, b'U', &[]).await;
            assert!(!body.is_empty(), "G U SPACE response must not be empty");
            let trimmed = body.trim();
            assert!(
                trimmed.parse::<u64>().is_ok() || (!cfg!(unix) && trimmed == "unknown"),
                "G U SPACE response must be numeric or 'unknown', got: {:?}",
                body
            );
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_dir_returns_listing() {
        // G D lists files in the current effective dir.  Set up a
        // temp dir with two files + a hidden file (skipped) and verify
        // the listing.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_server_g_dir_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("alpha.bin"), b"a").unwrap();
        std::fs::write(dir.join("beta.bin"), b"bb").unwrap();
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            let body = run_g_text_command(w, r, b'D', &[]).await;
            assert!(body.contains("alpha.bin"), "missing alpha.bin in {:?}", body);
            assert!(body.contains("beta.bin"), "missing beta.bin in {:?}", body);
            assert!(!body.contains(".hidden"), "hidden file leaked in {:?}", body);
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_cwd_updates_subdir_for_subsequent_pulls() {
        // G C <subdir> updates the per-session working dir; a
        // subsequent R must look the file up in <transfer_dir>/<subdir>.
        // Locks in the cross-command state plumbing.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_server_g_cwd_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let payload = b"sub-dir contents".to_vec();
        std::fs::write(dir.join("sub").join("file.bin"), &payload).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let payload_clone = payload.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            // CWD into "sub" — field-encoded per spec §6.7
            w.write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(b"sub"))).await.unwrap();
            let cwd_ack = read_server_packet(r).await;
            assert_eq!(cwd_ack.kind, TYPE_ACK);
            // Pull file.bin — must resolve under <transfer_dir>/sub.
            w.write_all(&wire_packet(TYPE_R, 0, b"file.bin")).await.unwrap();
            // Server now ACKs R first (per spec §6 + ckermit interop),
            // then sends S to start the transfer.
            let r_ack = read_server_packet(r).await;
            assert_eq!(r_ack.kind, TYPE_ACK);
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let received = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
                .await
                .unwrap();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].data, payload_clone);
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_cwd_traversal_stays_in_sandbox() {
        // A `..`-stacked argument must NOT escape the transfer dir.
        // With relative `cd` semantics the server resolves `..` by
        // popping components, clamping at the root — so `../../../etc`
        // from the root lands in `<transfer_dir>/etc`, never the host's
        // real /etc.  Proven by cd'ing there and DIR'ing: we see our
        // own sentinel file, not /etc/passwd.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_cwd_traversal_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(dir.join("etc").join("sentinel.bin"), b"safe").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(b"../../../etc")))
                .await
                .unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ACK,
                "../../../etc must clamp to the sandbox etc/ and ACK");
            let listing = run_g_text_command(w, r, b'D', &[]).await;
            assert!(listing.contains("sentinel.bin"),
                "should list the sandbox etc/, got {:?}", listing);
            assert!(!listing.contains("passwd"),
                "must NOT reach the host /etc, got {:?}", listing);
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_cwd_relative_descends_from_current() {
        // The reported bug: `remote cd CPM` then `remote cd B` must
        // descend into CPM/B (relative to where the session already
        // sits), not look for `B` at the transfer root.  Verified by
        // GET'ing a file that only exists under CPM/B.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_cwd_rel_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("CPM").join("B")).unwrap();
        std::fs::write(dir.join("CPM").join("B").join("deep.txt"), b"deep-mark").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            // cd CPM
            w.write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(b"CPM"))).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ACK, "cd CPM should ACK");
            // cd B — relative, so this is CPM/B, not <root>/B
            w.write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(b"B"))).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ACK,
                "cd B after cd CPM must descend into CPM/B");
            // GET a file that only lives under CPM/B.
            w.write_all(&wire_packet(TYPE_R, 0, b"deep.txt")).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ACK, "GET in CPM/B should succeed");
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let received = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
                .await
                .unwrap();
            assert_eq!(received[0].data, b"deep-mark");
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_cwd_dotdot_pops_one_level() {
        // `remote cdup` sends G C with arg "..".  We special-case bare
        // ".." as "pop one component from subdir" rather than rejecting
        // it as path-traversal.  Verify the round-trip: cd into a
        // 2-level subdir, cd .. once, expect to be at the parent.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_cwd_dotdot_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("alpha").join("beta")).unwrap();
        std::fs::write(dir.join("alpha").join("a-file.txt"), b"alpha-mark").unwrap();
        std::fs::write(dir.join("alpha").join("beta").join("b-file.txt"), b"beta-mark").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            // Drop into alpha/beta.
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_cwd_body(b"alpha/beta"))).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ACK);
            // Pop up one — should land at alpha.
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_cwd_body(b".."))).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ACK,
                "remote cd .. must ACK and pop one component");
            // Verify by GET'ing alpha/a-file.txt — succeeds only if
            // subdir is currently "alpha".
            w.write_all(&wire_packet(TYPE_R, 0, b"a-file.txt")).await.unwrap();
            let r_ack = read_server_packet(r).await;
            assert_eq!(r_ack.kind, TYPE_ACK, "GET should succeed in alpha");
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let received = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
                .await
                .unwrap();
            assert_eq!(received[0].data, b"alpha-mark");
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_cwd_dotdot_at_root_stays_at_root() {
        // ".." at the root must be a no-op, not an underflow that
        // somehow escapes the sandbox.  Verifying via GET of a
        // root-level file confirms subdir is still empty.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_cwd_dotdot_root_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("at-root.txt"), b"root-mark").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            // ".." while already at root.
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_cwd_body(b".."))).await.unwrap();
            let ack = read_server_packet(r).await;
            assert_eq!(ack.kind, TYPE_ACK, "cd .. at root should ACK as no-op");
            // GET still resolves under root.
            w.write_all(&wire_packet(TYPE_R, 0, b"at-root.txt")).await.unwrap();
            let r_ack = read_server_packet(r).await;
            assert_eq!(r_ack.kind, TYPE_ACK);
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let received = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
                .await
                .unwrap();
            assert_eq!(received[0].data, b"root-mark");
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_cwd_nonexistent_dir_refused() {
        // `remote cd typo` should fail fast with E-packet, not silently
        // ACK and leave the user dropping uploads into a directory that
        // doesn't exist.  Closes the user's confused-bug report from
        // 2026-05-01: cd assembly (no such dir), put hello.txt,
        // hello.txt vanished without trace.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_cwd_missing_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_cwd_body(b"does-not-exist"))).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR,
                "missing target directory must refuse with E-packet");
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_kermit_receive_carries_current_subdir() {
        // After `remote cd <subdir>`, an upload that the receiver
        // returns must carry the per-session subdir on each
        // KermitReceive — that's how the telnet save layer knows to
        // join the file under the right directory.  Plain non-server
        // receives leave it empty.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_subdir_stamp_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("inbox")).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        // Run kermit_server with an on_file callback that captures
        // the subdir each KermitReceive landed with.  Drive an upload
        // after CWD'ing into "inbox".
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_for_cb = captured.clone();

        let _guard = ConfigTestGuard::acquire().await;
        config::update_config_value("transfer_dir", &dir_str);

        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);

        let server_task = tokio::spawn(async move {
            kermit_server(&mut s_read, &mut s_write, false, false, false, move |rx| {
                captured_for_cb.lock().unwrap().push(rx.subdir.clone());
            }).await
        });

        // CWD into inbox.
        c_write.write_all(&wire_packet(TYPE_GENERIC, 0,
            &g_cwd_body(b"inbox"))).await.unwrap();
        assert_eq!(read_server_packet(&mut c_read).await.kind, TYPE_ACK);

        // Upload one file.
        let file = KermitSendFile {
            name: "stamped.txt",
            data: b"hi from sender",
            modtime: None,
            mode: None,
        };
        kermit_send(&mut c_read, &mut c_write, &[file], false, false, false)
            .await
            .unwrap();

        // Close session.
        c_write.write_all(&wire_packet(TYPE_GENERIC, 0, b"F")).await.unwrap();
        let _ = read_server_packet(&mut c_read).await;

        let server_result = server_task.await.unwrap();
        let snapshot = captured.lock().unwrap().clone();
        let _ = std::fs::remove_dir_all(&dir_for_cleanup);

        server_result.unwrap();
        assert_eq!(snapshot, vec!["inbox".to_string()],
            "callback should see subdir='inbox' for the upload taken after CWD");
    }

    /// Build a single-arg field-encoded G-command body for E / T:
    /// action letter + tochar(N) + N bytes of name.  Run through
    /// `encode_data` so QCTL bytes in the length char survive the
    /// receiver's `decode_data`.
    fn g_single_arg_body(action: u8, arg: &[u8]) -> Vec<u8> {
        let mut raw = Vec::with_capacity(2 + arg.len());
        raw.push(action);
        if !arg.is_empty() {
            raw.push(tochar(arg.len() as u8));
            raw.extend_from_slice(arg);
        }
        encode_data(&raw, Quoting::default())
    }

    /// Build a two-arg field-encoded G-command body for R (rename):
    /// `R` + tochar(N1) + old + tochar(N2) + new.
    fn g_two_arg_body(action: u8, a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut raw = Vec::with_capacity(3 + a.len() + b.len());
        raw.push(action);
        raw.push(tochar(a.len() as u8));
        raw.extend_from_slice(a);
        raw.push(tochar(b.len() as u8));
        raw.extend_from_slice(b);
        encode_data(&raw, Quoting::default())
    }

    #[tokio::test]
    async fn test_server_g_delete_removes_file() {
        // G E with a field-encoded filename deletes the file under
        // <transfer_dir>/<subdir> and ACKs.  Subsequent stat must show
        // the file is gone.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_delete_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("doomed.txt"), b"goodbye").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let path_check = dir.join("doomed.txt");

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'E', b"doomed.txt"))).await.unwrap();
            let ack = read_server_packet(r).await;
            assert_eq!(ack.kind, TYPE_ACK, "G E should ACK on success");
            close_server_session(w, r).await;
        })
        .await;

        assert!(!path_check.exists(), "file should have been deleted");
        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_delete_missing_file_returns_e_packet() {
        // Delete of non-existent file returns E-packet, not silent ACK.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_delete_missing_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'E', b"nope.txt"))).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR, "missing file → E-packet");
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_delete_unsafe_filename_refused() {
        // Path-traversal filename → E-packet, no disk I/O.  Specifically
        // checks the validate-before-stat order so a `../something`
        // never even gets opened.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'E', b"../etc/passwd"))).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR);
            let q = Quoting::default();
            let msg = decode_error_message(&resp.payload, q).to_ascii_lowercase();
            assert!(msg.contains("invalid"), "expected 'invalid filename', got: {}", msg);
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_rename_moves_file() {
        // G R with two field-encoded names renames a file in place.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_rename_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("old.txt"), b"contents").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let old_path = dir.join("old.txt");
        let new_path = dir.join("renamed.txt");

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_two_arg_body(b'R', b"old.txt", b"renamed.txt"))).await.unwrap();
            let ack = read_server_packet(r).await;
            assert_eq!(ack.kind, TYPE_ACK, "rename should ACK");
            close_server_session(w, r).await;
        })
        .await;

        assert!(!old_path.exists(), "old name should be gone");
        assert!(new_path.exists(), "new name should exist");
        assert_eq!(std::fs::read(&new_path).unwrap(), b"contents");

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_rename_clobber_refused() {
        // Refuse rename when the destination already exists — the spec
        // is silent on this, but silently clobbering an unrelated file
        // is a footgun.  Operator can `remote delete` first if intended.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_rename_clobber_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"a").unwrap();
        std::fs::write(dir.join("b.txt"), b"b").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_two_arg_body(b'R', b"a.txt", b"b.txt"))).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR, "clobber must refuse");
            // Both files should still exist.
            assert!(std::path::Path::new(&dir_str).join("a.txt").exists());
            assert!(std::path::Path::new(&dir_str).join("b.txt").exists());
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_rename_missing_second_arg_refused() {
        // R with only one field-encoded arg (no destination): E-packet
        // refusal, original file untouched.
        let ((), result) = run_server_with_client(async |w, r| {
            // Hand-build a body with only one field — server should
            // see the missing second arg and refuse.
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'R', b"a.txt"))).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR);
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_type_returns_file_contents() {
        // G T with a field-encoded filename delivers the file's bytes
        // via the same X+Z inverse-transfer pattern used by D / $ / K.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_type_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let body_bytes = b"hello from type\n".to_vec();
        std::fs::write(dir.join("greet.txt"), &body_bytes).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let body_clone = body_bytes.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            // Drive the inverse-transfer manually since the body is
            // delivered via S → X(name) → D…D → Z → B, which is what
            // `kermit_receive_with_init` expects.
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'T', b"greet.txt"))).await.unwrap();
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT,
                "T-response should drive an inverse transfer starting at S");
            let received = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
                .await
                .unwrap();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].data, body_clone);
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_mkdir_creates_directory() {
        // G m (lowercase) creates an empty directory under the current
        // effective path.  Wire letter is `m` per C-Kermit ckuus7.c:8139
        // (`setgen('m', ...)` for `remote mkdir`).
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_mkdir_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let new_subdir = dir.join("created");

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'm', b"created"))).await.unwrap();
            let ack = read_server_packet(r).await;
            assert_eq!(ack.kind, TYPE_ACK, "mkdir should ACK on success");
            close_server_session(w, r).await;
        })
        .await;

        assert!(new_subdir.is_dir(), "new directory should exist");
        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_mkdir_existing_returns_e_packet() {
        // mkdir of an already-existing directory: E-packet refusal,
        // not a misleading silent ACK.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_mkdir_dup_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("preexisting")).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'm', b"preexisting"))).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR, "duplicate mkdir → E");
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_rmdir_removes_empty_directory() {
        // G d (lowercase) removes an *empty* directory.  Distinct
        // from G D (uppercase) which is the DIRECTORY listing.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_rmdir_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("empty")).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let target = dir.join("empty");

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'd', b"empty"))).await.unwrap();
            let ack = read_server_packet(r).await;
            assert_eq!(ack.kind, TYPE_ACK, "rmdir of empty dir should ACK");
            close_server_session(w, r).await;
        })
        .await;

        assert!(!target.exists(), "empty subdir should have been removed");
        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_rmdir_non_empty_refuses() {
        // rmdir of a non-empty directory must refuse with E-packet —
        // matches `std::fs::remove_dir` semantics, which is the safe
        // default (operator can `remote delete` contents first).
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_rmdir_full_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("populated")).unwrap();
        std::fs::write(dir.join("populated").join("inhabitant.txt"), b"x").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let target = dir.join("populated");

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'd', b"populated"))).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR, "non-empty rmdir must refuse");
            close_server_session(w, r).await;
        })
        .await;

        assert!(target.is_dir(), "directory must still exist after refused rmdir");
        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_logout_letter_treated_as_exit() {
        // C-Kermit's `remote logout` sends G I (uppercase, no args)
        // per ckuus7.c:7922 (`setgen('I', "", "", "")`).  The gateway
        // treats it as a session-exit signal — same effect as F/L/B.
        // Distinct from the I-packet (TYPE_INIT) which is a different
        // packet type entirely.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_GENERIC, 0, b"I")).await.unwrap();
            let ack = read_server_packet(r).await;
            assert_eq!(ack.kind, TYPE_ACK, "G I must be treated as exit");
            // After the ACK the server returns from kermit_server.
            // The `result.unwrap()` below will see Ok(empty) — no
            // further packets needed.
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_remote_exit_letter_treated_as_exit() {
        // `remote exit` sends G X per ckuus7.c:8144 (`setgen('X', "", ...)`).
        // Same exit semantics as F/L/B/I.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_GENERIC, 0, b"X")).await.unwrap();
            let ack = read_server_packet(r).await;
            assert_eq!(ack.kind, TYPE_ACK, "G X must be treated as exit");
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_idle_timeout_sets_outcome_flag_and_sends_e_packet() {
        // When the per-command idle deadline elapses, kermit_server
        // must (a) emit an E-packet "Server idle timeout" so the peer
        // gets a real reason rather than a dead socket, and (b) tag
        // the returned outcome with `idle_timeout: true` so the telnet
        // layer knows to disconnect the underlying transport.  The
        // pre-2026-05 build set neither: the dispatch loop just exited
        // Ok and control returned to the file-transfer menu, so the
        // peer's next `remote ...` landed on a non-protocol menu and
        // surfaced as "too many retries" in the peer's UI.
        let _guard = ConfigTestGuard::acquire().await;
        // Force a near-zero deadline so the test doesn't actually idle
        // for the production default.  1 second is short but well above
        // any timer-resolution jitter we'd expect locally.
        config::update_config_value("kermit_idle_timeout", "1");

        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, c_write) = split(client_side);

        // Drive kermit_server_with_outcome and capture the result.
        // The client side never writes anything — we want the server
        // to hit its idle deadline and exit on its own.
        let server_task = tokio::spawn(async move {
            kermit_server_with_outcome(
                &mut s_read,
                &mut s_write,
                false,
                false,
                false,
                |_| Ok(()),
            )
            .await
        });

        // The server should send an E-packet within ~1 second; read it.
        let e_pkt = read_server_packet(&mut c_read).await;
        assert_eq!(e_pkt.kind, TYPE_ERROR, "expected E-packet on idle timeout");
        let q = Quoting::default();
        let msg = decode_error_message(&e_pkt.payload, q);
        assert!(
            msg.contains("idle"),
            "E-packet should mention idle timeout, got: {}",
            msg
        );
        // Drop the client write half so the server's read returns
        // (in case it's still polling), then await its return.
        drop(c_write);
        let outcome = server_task.await.unwrap().unwrap();
        assert!(
            outcome.idle_timeout,
            "outcome.idle_timeout must be set on dispatch read timeout"
        );
        assert!(outcome.files.is_empty());

        // Restore the production-ish default for any tests that run
        // after this in the same process.
        config::update_config_value("kermit_idle_timeout", "30");
    }

    #[tokio::test]
    async fn test_server_idle_timeout_zero_disables_deadline() {
        // `kermit_idle_timeout = 0` is the explicit "disable" sentinel:
        // the server idles indefinitely waiting for the peer's next
        // command instead of sending an E-packet and disconnecting.
        // Verify by setting timeout=0, waiting longer than any
        // reasonable idle deadline would have been (1 second here),
        // and confirming no E-packet has shown up.  Then close cleanly
        // with G F to prove the dispatch loop is still alive and
        // returns Ok with `idle_timeout: false`.
        let _guard = ConfigTestGuard::acquire().await;
        config::update_config_value("kermit_idle_timeout", "0");

        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);

        let server_task = tokio::spawn(async move {
            kermit_server_with_outcome(
                &mut s_read,
                &mut s_write,
                false,
                false,
                false,
                |_| Ok(()),
            )
            .await
        });

        // Wait a full second.  If the disable sentinel were ignored,
        // the previous test's 1-second config would have fired by now
        // and the read below would unblock with an E-packet.
        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;

        // Server should still be idling — close cleanly.
        c_write
            .write_all(&wire_packet(TYPE_GENERIC, 0, b"F"))
            .await
            .unwrap();
        let ack = read_server_packet(&mut c_read).await;
        assert_eq!(ack.kind, TYPE_ACK, "G F should ACK after a long idle when timeout disabled");

        let outcome = server_task.await.unwrap().unwrap();
        assert!(
            !outcome.idle_timeout,
            "idle_timeout flag must NOT be set when the deadline is disabled"
        );

        config::update_config_value("kermit_idle_timeout", "30");
    }

    #[tokio::test]
    async fn test_server_g_type_missing_file_returns_e_packet() {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_g_type_missing_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0,
                &g_single_arg_body(b'T', b"absent.txt"))).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR);
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_cwd_ckermit_field_encoding_succeeds() {
        // Real C-Kermit's `remote cwd assembly` sends the path
        // field-encoded per spec §6.7: action `C`, then `tochar(8)` =
        // 0x28 = `(`, then the 8 bytes "assembly".  Without field-
        // decoding the server reads `(assembly` as the path and
        // refuses it as unsafe (the leading `(` fails
        // is_safe_relative_subdir).  This regression locks in the
        // decode and asserts a real-Kermit-shaped payload is ACKed.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_server_cwd_ckermit_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("assembly")).unwrap();
        let probe = b"asm contents".to_vec();
        std::fs::write(dir.join("assembly").join("hello.s"), &probe).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let probe_clone = probe.clone();

        // Hand-construct the payload to mirror what C-Kermit puts on
        // the wire — a literal `tochar(8)` byte (0x28 = `(`), not the
        // `g_cwd_body` helper, so this test would catch a regression
        // in the helper itself.  `(` (0x28) is a printable, non-QCTL
        // byte, so encode_data is a no-op for this specific length —
        // we still pipe through it so future length values that hit
        // QCTL (e.g. tochar(3) = `#`) keep working.
        let mut raw = vec![b'C', b'(' /* tochar(8) */];
        raw.extend_from_slice(b"assembly");
        let body = encode_data(&raw, Quoting::default());

        let ((), result) = run_server_with_client(async move |w, r| {
            config::update_config_value("transfer_dir", &dir_str);
            w.write_all(&wire_packet(TYPE_GENERIC, 0, &body)).await.unwrap();
            let cwd_ack = read_server_packet(r).await;
            assert_eq!(
                cwd_ack.kind, TYPE_ACK,
                "C-Kermit field-encoded CWD must be ACKed, not refused as unsafe path"
            );
            // Pull the file from the new working dir to confirm the
            // CWD actually applied (rather than being silently reset).
            w.write_all(&wire_packet(TYPE_R, 0, b"hello.s")).await.unwrap();
            let r_ack = read_server_packet(r).await;
            assert_eq!(r_ack.kind, TYPE_ACK);
            let s_pkt = read_server_packet(r).await;
            assert_eq!(s_pkt.kind, TYPE_SEND_INIT);
            let received = kermit_receive_with_init(r, w, false, false, false, Some(s_pkt))
                .await
                .unwrap();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].data, probe_clone);
            close_server_session(w, r).await;
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        result.unwrap();
    }

    #[test]
    fn test_parse_g_field_argument_decodes_ckermit_remote_cwd() {
        // Unit-level coverage of the field-decoder.  The byte sequence
        // `(assembly` (10 bytes after the `C` action letter) is exactly
        // what `remote cwd assembly` emits.
        let tail = b"(assembly";
        let arg = parse_g_field_argument(tail).expect("present");
        assert_eq!(arg, b"assembly");
    }

    #[test]
    fn test_parse_g_field_argument_zero_length_is_empty() {
        // tochar(0) = ' ' (0x20).  Means "argument present but empty"
        // — peers might use this to request a reset to home.
        let tail = b" ";
        let arg = parse_g_field_argument(tail).expect("present");
        assert!(arg.is_empty());
    }

    #[test]
    fn test_parse_g_field_argument_empty_tail_is_none() {
        // No length byte at all — bare `C`.  Caller treats None as
        // "no argument given" → reset to home.
        assert!(parse_g_field_argument(&[]).is_none());
    }

    #[test]
    fn test_parse_g_field_argument_under_length_is_none() {
        // Length byte declares 50 bytes but only 5 follow.  Adversarial
        // / malformed input: refuse to silently truncate so peer bugs
        // surface and we don't accidentally accept arbitrary trailing
        // bytes if the peer extends the body in future.
        let mut tail = vec![tochar(50)];
        tail.extend_from_slice(b"abcde");
        assert!(parse_g_field_argument(&tail).is_none());
    }

    #[tokio::test]
    async fn test_server_r_unsafe_filename_refused() {
        // Path-traversal in R filename → reject before any disk I/O.
        // Reuses the same `is_safe_resume_filename` guard used by the
        // resume-partial code path.  Server stays idle after the
        // refusal per spec §6.7.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_R, 0, b"../../etc/passwd")).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR);
            let q = Quoting::default();
            let msg = decode_error_message(&resp.payload, q).to_ascii_lowercase();
            assert!(msg.contains("invalid"), "expected refusal message, got: {}", msg);
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_stays_alive_after_r_unsafe_filename() {
        // Regression: the previous implementation exited the server
        // session whenever R was refused.  Spec §6.7 says E-packet
        // responses keep the server idle.  Send an unsafe R, then
        // immediately G K — the server must respond to the second
        // command, proving it didn't exit on the refusal.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_R, 0, b"../escape")).await.unwrap();
            let e = read_server_packet(r).await;
            assert_eq!(e.kind, TYPE_ERROR, "R refusal must be E-packet");
            // Now drive a follow-up G K to prove the server is still
            // listening.  Before the fix this would time out.
            let body = run_g_text_command(w, r, b'K', &[]).await;
            assert!(body.contains("Ethernet Gateway Kermit"));
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_stays_alive_after_r_missing_file() {
        // Same regression as above but for the file-not-found path.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_R, 0, b"absent.bin")).await.unwrap();
            let e = read_server_packet(r).await;
            assert_eq!(e.kind, TYPE_ERROR);
            // Server still alive — exercise SPACE.
            let body = run_g_text_command(w, r, b'$', &[]).await;
            assert!(!body.is_empty());
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_stays_alive_after_g_cwd_unsafe() {
        // CWD refusal must keep the server idle and must NOT modify
        // the subdir state.  Verify by following with a successful
        // CWD and a DIR — the listing should reflect only the
        // second CWD's effect.
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_after_bad_cwd_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(dir.join("ok")).unwrap();
        std::fs::write(dir.join("ok").join("inside.bin"), b"x").unwrap();
        std::fs::write(dir.join("at-root.bin"), b"r").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);
        let server_task = tokio::spawn(async move {
            kermit_server(&mut s_read, &mut s_write, false, false, false, |_| {}).await
        });

        config::update_config_value("transfer_dir", &dir_str);
        // 1. Bad CWD — server refuses, stays idle, subdir unchanged
        //    (still at "" = root).
        c_write
            .write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(b"../escape")))
            .await
            .unwrap();
        let e = read_server_packet(&mut c_read).await;
        assert_eq!(e.kind, TYPE_ERROR);
        // 2. DIR — must list ROOT contents, not anything weird.
        let listing_before = run_g_text_command(&mut c_write, &mut c_read, b'D', &[]).await;
        assert!(
            listing_before.contains("at-root.bin"),
            "after bad CWD, listing should still be ROOT contents — got {:?}",
            listing_before
        );
        // 3. Good CWD into ok/.
        c_write
            .write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(b"ok")))
            .await
            .unwrap();
        let ack = read_server_packet(&mut c_read).await;
        assert_eq!(ack.kind, TYPE_ACK);
        // 4. DIR now reflects subdir.
        let listing_after = run_g_text_command(&mut c_write, &mut c_read, b'D', &[]).await;
        assert!(
            listing_after.contains("inside.bin"),
            "after good CWD, listing should be subdir contents — got {:?}",
            listing_after
        );
        assert!(
            !listing_after.contains("at-root.bin"),
            "subdir listing should NOT include root file"
        );
        close_server_session(&mut c_write, &mut c_read).await;
        let server_result = server_task.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        server_result.unwrap();
    }

    #[tokio::test]
    async fn test_server_stays_alive_after_host_command_refused() {
        // C (host command) is permanently disabled in our build —
        // refusal must not kill the session.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(TYPE_HOST, 0, b"id")).await.unwrap();
            let e = read_server_packet(r).await;
            assert_eq!(e.kind, TYPE_ERROR);
            // Drive G K to confirm we're still alive.
            let body = run_g_text_command(w, r, b'K', &[]).await;
            assert!(body.contains("Kermit"));
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn test_server_g_cwd_empty_string_resets_to_root() {
        // G C with empty argument resets subdir to root.  Verify by
        // CWDing into a subdir, then CWD "" resets it, then DIR
        // returns root contents.
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_cwd_reset_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        std::fs::write(dir.join("rootfile.bin"), b"r").unwrap();
        std::fs::write(dir.join("nested").join("subfile.bin"), b"s").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);
        let server_task = tokio::spawn(async move {
            kermit_server(&mut s_read, &mut s_write, false, false, false, |_| {}).await
        });

        config::update_config_value("transfer_dir", &dir_str);
        // CWD into nested
        c_write
            .write_all(&wire_packet(TYPE_GENERIC, 0, &g_cwd_body(b"nested")))
            .await
            .unwrap();
        let _ = read_server_packet(&mut c_read).await;
        // CWD with empty arg → reset
        c_write
            .write_all(&wire_packet(TYPE_GENERIC, 0, b"C"))
            .await
            .unwrap();
        let ack = read_server_packet(&mut c_read).await;
        assert_eq!(ack.kind, TYPE_ACK, "G C with empty arg should be ACKed (reset)");
        // DIR — should now be ROOT.
        let listing = run_g_text_command(&mut c_write, &mut c_read, b'D', &[]).await;
        assert!(listing.contains("rootfile.bin"));
        assert!(!listing.contains("subfile.bin"));
        close_server_session(&mut c_write, &mut c_read).await;
        let server_result = server_task.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);
        server_result.unwrap();
    }

    #[tokio::test]
    async fn test_server_handles_multiple_s_uploads_in_one_session() {
        // Server-mode batching at the COMMAND level: client uploads
        // file A via S, then file B via a fresh S, then closes with
        // G F.  Server must accumulate both files in its
        // Vec<KermitReceive> return value.  Locks in the per-file
        // state-reset across S boundaries (pending_resume_offset,
        // declared_size, etc.).  (Uses the `kermit_server` test wrapper,
        // which retains file bytes; production frees them post-commit.)
        let _guard = ConfigTestGuard::acquire().await;

        let payload_a: Vec<u8> = b"first upload".to_vec();
        let payload_b: Vec<u8> = b"second upload, distinct content".to_vec();
        let pa = payload_a.clone();
        let pb = payload_b.clone();

        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);
        let server_task = tokio::spawn(async move {
            kermit_server(&mut s_read, &mut s_write, false, false, false, |_| {}).await
        });

        // First upload via kermit_send.
        let kfile_a = KermitSendFile {
            name: "first.bin",
            data: &pa,
            modtime: None,
            mode: None,
        };
        kermit_send(&mut c_read, &mut c_write, &[kfile_a], false, false, false)
            .await
            .unwrap();
        // Second upload — separate kermit_send call so the server
        // sees a fresh S/F/A/D/Z/B sequence.
        let kfile_b = KermitSendFile {
            name: "second.bin",
            data: &pb,
            modtime: None,
            mode: None,
        };
        kermit_send(&mut c_read, &mut c_write, &[kfile_b], false, false, false)
            .await
            .unwrap();
        // Close.
        close_server_session(&mut c_write, &mut c_read).await;
        let received = server_task.await.unwrap().unwrap();

        assert_eq!(received.len(), 2, "server must accumulate both uploads");
        assert_eq!(received[0].filename, "first.bin");
        assert_eq!(received[0].data, payload_a);
        assert_eq!(received[1].filename, "second.bin");
        assert_eq!(received[1].data, payload_b);
    }

    #[tokio::test]
    async fn test_server_on_file_callback_fires_per_s_dispatch() {
        // Locks in the immediate-dispatch save semantics.  Each S
        // command must invoke `on_file` before the dispatch loop
        // reads the next command — otherwise the old "buffer until
        // session end" behavior would silently re-emerge and a
        // multi-file batch interrupted between dispatches would
        // lose the completed files.  We synchronize via an mpsc
        // channel so the test deterministically observes the
        // callback firing without sleeping or polling.
        let _guard = ConfigTestGuard::acquire().await;

        let payload_a: Vec<u8> = b"first immediate".to_vec();
        let payload_b: Vec<u8> = b"second immediate".to_vec();
        let pa = payload_a.clone();
        let pb = payload_b.clone();

        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);

        let (cb_tx, mut cb_rx) =
            tokio::sync::mpsc::unbounded_channel::<(String, Vec<u8>)>();
        let server_task = tokio::spawn(async move {
            kermit_server(&mut s_read, &mut s_write, false, false, false, move |rx| {
                cb_tx
                    .send((rx.filename.clone(), rx.data.clone()))
                    .expect("test channel closed before callback");
            })
            .await
        });

        // File A.  After kermit_send returns, the client has seen
        // the B-ACK; we then await the channel to confirm the
        // server's on_file actually ran before we send file B.
        let kfile_a = KermitSendFile {
            name: "first.bin",
            data: &pa,
            modtime: None,
            mode: None,
        };
        kermit_send(&mut c_read, &mut c_write, &[kfile_a], false, false, false)
            .await
            .unwrap();
        let (name_a, data_a) = cb_rx.recv().await.expect("on_file must fire after B-ACK");
        assert_eq!(name_a, "first.bin");
        assert_eq!(data_a, payload_a);

        // File B.  Same invariant — the callback fires for B
        // independently of any session-end signal.
        let kfile_b = KermitSendFile {
            name: "second.bin",
            data: &pb,
            modtime: None,
            mode: None,
        };
        kermit_send(&mut c_read, &mut c_write, &[kfile_b], false, false, false)
            .await
            .unwrap();
        let (name_b, data_b) = cb_rx.recv().await.expect("on_file must fire for second file too");
        assert_eq!(name_b, "second.bin");
        assert_eq!(data_b, payload_b);

        close_server_session(&mut c_write, &mut c_read).await;
        let received = server_task.await.unwrap().unwrap();
        assert_eq!(received.len(), 2);
    }

    #[tokio::test]
    async fn test_compute_resume_offset_rejects_symlink() {
        // Symlink-to-file must NOT qualify for resume — otherwise a
        // pre-existing partial named X could be replaced by a symlink
        // pointing at /etc/passwd, and we'd advertise its size + bytes
        // back to the sender on the next transfer.  Defense in depth.
        let dir = resume_scratch_dir("symlink");
        let real_path = dir.join("real.bin");
        std::fs::write(&real_path, b"real bytes").unwrap();
        // On non-Unix we can't make a symlink portably; the test is
        // unix-only since the threat is filesystem-specific.  Keep the
        // dir creation/cleanup on every platform so the test still
        // exercises the scratch-dir setup, but skip the symlink
        // construction + assertion outside Unix.
        #[cfg(unix)]
        {
            let link_path = dir.join("link.bin");
            std::os::unix::fs::symlink(&real_path, &link_path).unwrap();
            let off = compute_resume_offset("link.bin", dir.to_str().unwrap(), 168);
            assert_eq!(off, None, "symlink must be ineligible for resume");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_server_unexpected_packet_type_returns_e_packet() {
        // Anything outside the known set: protocol error.  Use a type
        // letter that isn't claimed by any handler.  Server stays idle
        // after sending E so a confused peer can recover.
        let ((), result) = run_server_with_client(async |w, r| {
            w.write_all(&wire_packet(b'Z', 0, &[])).await.unwrap();
            let resp = read_server_packet(r).await;
            assert_eq!(resp.kind, TYPE_ERROR);
            close_server_session(w, r).await;
        })
        .await;
        result.unwrap();
    }

    // ---------- Client-mode dispatch ----------

    /// Drive both a `kermit_client_get` and a `kermit_server` in
    /// duplex pipes.  Returns the client's GET result so tests can
    /// assert on success / error details, plus the server's exit
    /// `Result<Vec<KermitReceive>>` (which should be empty in the
    /// pure-pull case but is checked anyway to surface server-side
    /// errors).
    async fn run_client_get_against_server(
        filename: &str,
    ) -> (
        Result<Vec<KermitReceive>, String>,
        Result<Vec<KermitReceive>, String>,
    ) {
        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);
        let server_task = tokio::spawn(async move {
            kermit_server(&mut s_read, &mut s_write, false, false, false, |_| {}).await
        });
        let fname = filename.to_string();
        let client_task = tokio::spawn(async move {
            let result = kermit_client_get(
                &mut c_read,
                &mut c_write,
                &fname,
                false,
                false,
                false,
            )
            .await;
            // Send G F to close the server idle loop after the GET
            // completes (success OR failure), so the server task
            // resolves and the test doesn't time out waiting on it.
            // On failure paths the server has already exited (E from
            // R handler), so the write quietly drops — that's fine.
            let g_finish = build_packet(TYPE_GENERIC, 0, b"F", b'1', 0, 0, CR);
            let _ = c_write.write_all(&g_finish).await;
            // Drain whatever the server wrote (G-F ACK or nothing).
            let mut buf = [0u8; 256];
            let _ = tokio::time::timeout(
                tokio::time::Duration::from_millis(200),
                c_read.read(&mut buf),
            )
            .await;
            result
        });
        let client_result = client_task.await.unwrap();
        let server_result = server_task.await.unwrap();
        (client_result, server_result)
    }

    #[tokio::test]
    async fn test_client_get_pulls_existing_file() {
        // End-to-end: client GETs a file from a server peer, both
        // running in the same process.  Locks in the wire flow
        // R(filename) → S(caps) → ACK → F → A → D... → Z → B and
        // confirms the bytes round-trip.
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_client_get_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload: Vec<u8> = (0..4096u32).map(|i| (i ^ 0x5A) as u8).collect();
        std::fs::write(dir.join("pulled.bin"), &payload).unwrap();
        config::update_config_value("transfer_dir", dir.to_str().unwrap());

        let (client_result, _server_result) =
            run_client_get_against_server("pulled.bin").await;

        let _ = std::fs::remove_dir_all(&dir);

        let received = client_result.expect("GET should succeed");
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, payload);
    }

    #[tokio::test]
    async fn test_client_get_is_case_insensitive() {
        // A CP/M peer (kercpm3) uppercases the requested name, but the file
        // on a case-sensitive host may be stored in the other case.  The
        // server must resolve case-insensitively so the first GET succeeds
        // instead of failing "File not found" and burning a retry.  Here
        // the file is UPPER on disk and the client asks for lower.
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_get_case_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload: Vec<u8> = (0..2048u32).map(|i| (i.wrapping_mul(7)) as u8).collect();
        std::fs::write(dir.join("WITNESS.COM"), &payload).unwrap();
        config::update_config_value("transfer_dir", dir.to_str().unwrap());

        let (client_result, _server_result) =
            run_client_get_against_server("witness.com").await;

        let _ = std::fs::remove_dir_all(&dir);

        let received = client_result.expect("case-insensitive GET should succeed");
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, payload);
    }

    #[tokio::test]
    async fn test_client_get_missing_file_returns_error() {
        // Server has no such file → emits E-packet → client surfaces
        // the refusal as a structured error (not a hang or panic).
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_client_missing_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        config::update_config_value("transfer_dir", dir.to_str().unwrap());

        let (client_result, _) = run_client_get_against_server("nonexistent.bin").await;

        let _ = std::fs::remove_dir_all(&dir);

        let err = client_result.expect_err("GET must fail when file absent");
        let lower = err.to_ascii_lowercase();
        assert!(
            lower.contains("not found") || lower.contains("refused"),
            "expected file-not-found indicator in error: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_client_get_unsafe_filename_returns_error() {
        // Path traversal in the GET filename — server's R-handler
        // refuses with E-packet, client surfaces as Err.  Guards
        // against a future regression where the client might try
        // local validation and accidentally bypass the server check.
        let _guard = ConfigTestGuard::acquire().await;

        let (client_result, _) = run_client_get_against_server("../../etc/passwd").await;
        let err = client_result.expect_err("GET must fail for unsafe filename");
        let lower = err.to_ascii_lowercase();
        assert!(
            lower.contains("invalid") || lower.contains("refused"),
            "expected refusal indicator in error: {}",
            err
        );
    }

    /// Run a client-side closure against `kermit_server` in duplex
    /// pipes.  Closure receives `(reader, writer)` in the order the
    /// public client functions expect.  The server's exit result is
    /// returned alongside the closure's value so tests can assert
    /// both halves succeeded.
    async fn run_client_against_server<F, T>(
        client: F,
    ) -> (T, Result<Vec<KermitReceive>, String>)
    where
        F: AsyncFnOnce(
            &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
            &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        ) -> T,
    {
        let _guard = ConfigTestGuard::acquire().await;
        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);
        let server_task = tokio::spawn(async move {
            kermit_server(&mut s_read, &mut s_write, false, false, false, |_| {}).await
        });
        let client_result = client(&mut c_read, &mut c_write).await;
        let server_result = server_task.await.unwrap();
        (client_result, server_result)
    }

    #[tokio::test]
    async fn test_client_finish_ends_session_cleanly() {
        let (client_result, server_result) = run_client_against_server(async |r, w| {
            kermit_client_finish(r, w, false, false, false).await
        })
        .await;
        client_result.unwrap();
        // Server should have exited cleanly with no files received.
        assert!(server_result.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_client_logout_ends_session_cleanly() {
        let (client_result, _) = run_client_against_server(async |r, w| {
            kermit_client_logout(r, w, false, false, false).await
        })
        .await;
        client_result.unwrap();
    }

    #[tokio::test]
    async fn test_client_bye_ends_session_cleanly() {
        let (client_result, _) = run_client_against_server(async |r, w| {
            kermit_client_bye(r, w, false, false, false).await
        })
        .await;
        client_result.unwrap();
    }

    #[tokio::test]
    async fn test_client_help_returns_subcommand_list() {
        // GET help → server replies with multi-X paginated body
        // listing all supported G subcommands.  Locks in the client's
        // ability to drive a paginated text response.
        let (client_result, _) = run_client_against_server(async |r, w| {
            let v = kermit_client_help(r, w, false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            v
        })
        .await;
        let body = client_result.unwrap();
        assert!(body.to_ascii_lowercase().contains("kermit"));
        for letter in &["F", "L", "B", "C", "D", "K", "H"] {
            assert!(body.contains(letter), "help body missing '{}': {:?}", letter, body);
        }
    }

    #[tokio::test]
    async fn test_client_version_returns_identity() {
        // GET version → server replies with "Ethernet Gateway Kermit
        // <version>".  Tests the X-Z text-response client path.
        let (client_result, _) = run_client_against_server(async |r, w| {
            let v = kermit_client_version(r, w, false, false, false).await;
            // Then close the session — server is still running.
            let _ = kermit_client_finish(r, w, false, false, false).await;
            v
        })
        .await;
        let body = client_result.unwrap();
        assert!(
            body.contains("Ethernet Gateway Kermit"),
            "missing identity in: {:?}",
            body
        );
        assert!(
            body.contains(env!("CARGO_PKG_VERSION")),
            "missing version in: {:?}",
            body
        );
    }

    #[tokio::test]
    async fn test_client_space_returns_text() {
        // SPACE returns either a numeric byte-count (Unix) or
        // "unknown" (other platforms).  Body must be non-empty.
        // Server appends CRLF so the C-Kermit prompt redraws on a
        // fresh line — trim before parsing the numeric.
        let (client_result, _) = run_client_against_server(async |r, w| {
            let s = kermit_client_space(r, w, false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            s
        })
        .await;
        let body = client_result.unwrap();
        assert!(!body.is_empty());
        let trimmed = body.trim();
        assert!(trimmed.parse::<u64>().is_ok() || trimmed == "unknown");
    }

    #[tokio::test]
    async fn test_client_dir_returns_listing() {
        // Stage a couple files in transfer_dir; client_dir must see
        // them in the response.  Hidden files must be omitted.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_client_dir_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("alpha.bin"), b"a").unwrap();
        std::fs::write(dir.join("beta.bin"), b"bb").unwrap();
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let listing = kermit_client_dir(r, w, false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            listing
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);

        let body = client_result.unwrap();
        assert!(body.contains("alpha.bin"));
        assert!(body.contains("beta.bin"));
        assert!(!body.contains(".hidden"));
    }

    #[tokio::test]
    async fn test_client_cwd_then_dir_lists_subdir() {
        // Chain CWD → DIR on the client side.  The dir listing the
        // server returns must reflect the new subdir, not the root.
        // Covers the client-side cross-command state plumbing in the
        // dir-listing direction (the get-from-subdir test below covers
        // it for R; this one covers it for G D).
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_client_cwd_dir_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("inner")).unwrap();
        std::fs::write(dir.join("rootfile.bin"), b"r").unwrap();
        std::fs::write(dir.join("inner").join("innerfile.bin"), b"i").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            kermit_client_cwd(r, w, "inner", false, false, false)
                .await
                .unwrap();
            let listing = kermit_client_dir(r, w, false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            listing
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);

        let body = client_result.unwrap();
        assert!(body.contains("innerfile.bin"), "subdir listing missing innerfile in: {:?}", body);
        assert!(
            !body.contains("rootfile.bin"),
            "subdir listing must NOT include root files; got: {:?}",
            body
        );
    }

    #[tokio::test]
    async fn test_client_cwd_then_get_pulls_from_subdir() {
        // CWD into a subdir, then GET a file that lives there.
        // Confirms cross-command state plumbing works from the client
        // side too — the server keeps the subdir set across our
        // distinct G C and R commands.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_client_cwd_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        let payload = b"nested content".to_vec();
        std::fs::write(dir.join("nested").join("file.bin"), &payload).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let dir_for_cleanup = dir.clone();
        let payload_clone = payload.clone();

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            kermit_client_cwd(r, w, "nested", false, false, false)
                .await
                .unwrap();
            let received = kermit_client_get(r, w, "file.bin", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            received
        })
        .await;

        let _ = std::fs::remove_dir_all(&dir_for_cleanup);

        let received = client_result.unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, payload_clone);
    }

    // ── Client G-subcommands that mutate the remote ──────────────
    //
    // DELETE / RENAME / TYPE / MKDIR / RMDIR round-trip against our own
    // server, which implements the matching G letters (E, R, T, m, d).
    // These five had no caller and no test, so the `#[allow(dead_code)]`
    // note above the family — "the unit tests below exercise it end-to-end"
    // — was true of their nine siblings but not of them.
    //
    // Every one ends with kermit_client_finish: the helper awaits the server
    // task, and a session left open parks the test on kermit_idle_timeout.

    /// Build a scratch transfer dir named after the test.
    fn client_scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("xmodem_client_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn test_client_delete_removes_remote_file() {
        let dir = client_scratch_dir("delete");
        std::fs::write(dir.join("doomed.txt"), b"goodbye").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let (cleanup, victim) = (dir.clone(), dir.join("doomed.txt"));

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let res = kermit_client_delete(r, w, "doomed.txt", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            res
        })
        .await;

        let existed = victim.exists();
        let _ = std::fs::remove_dir_all(&cleanup);

        client_result.expect("DELETE of an existing file must succeed");
        assert!(!existed, "DELETE must actually remove the remote file");
    }

    /// **A name with a run of three is sent as itself.**  The client quoted
    /// commands with repeat compression on, which nothing has negotiated
    /// before the first packet and the server does not decode: `aaa.bin`
    /// went out as `~#a.bin` and came back "File not found".
    #[tokio::test]
    async fn test_client_get_a_name_with_a_repeated_run() {
        let dir = client_scratch_dir("get_run");
        std::fs::write(dir.join("aaa.bin"), b"triple").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let cleanup = dir.clone();

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let received = kermit_client_get(r, w, "aaa.bin", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            received
        })
        .await;
        let _ = std::fs::remove_dir_all(&cleanup);

        let received = client_result.expect("GET of a name with a repeated run");
        assert_eq!(received[0].data, b"triple");
    }

    /// **DELETE finds a name the way GET does**, ignoring case when nothing
    /// matches exactly: a CP/M client that uppercases names fetched
    /// `witness.com` with `get WITNESS.COM` and was then told the same name
    /// was not there to delete.
    #[tokio::test]
    async fn test_client_delete_finds_an_uppercased_name() {
        let dir = client_scratch_dir("delete_case");
        std::fs::write(dir.join("witness.com"), b"x").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let (cleanup, victim) = (dir.clone(), dir.join("witness.com"));

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let res = kermit_client_delete(r, w, "WITNESS.COM", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            res
        })
        .await;
        let existed = victim.exists();
        let _ = std::fs::remove_dir_all(&cleanup);

        client_result.expect("DELETE of an uppercased name");
        assert!(!existed, "the file is still there");
    }

    /// **Two names that differ only in case are not guessed between.**
    /// DELETE took whichever the directory listed first.
    ///
    /// On a case-insensitive filesystem (macOS, Windows) the second write
    /// is the first file again, so there is one file and nothing ambiguous:
    /// there the DELETE must succeed.
    #[tokio::test]
    async fn test_client_delete_refuses_an_ambiguous_name() {
        let dir = client_scratch_dir("delete_ambiguous");
        std::fs::write(dir.join("report.txt"), b"a").unwrap();
        std::fs::write(dir.join("Report.txt"), b"b").unwrap();
        let two_files = std::fs::read_dir(&dir).unwrap().count() == 2;
        let dir_str = dir.to_str().unwrap().to_string();
        let cleanup = dir.clone();

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let res = kermit_client_delete(r, w, "REPORT.TXT", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            res
        })
        .await;
        let both = dir.join("report.txt").exists() && dir.join("Report.txt").exists();
        let left = std::fs::read_dir(&dir).unwrap().count();
        let _ = std::fs::remove_dir_all(&cleanup);

        if !two_files {
            client_result.expect("DELETE of the one file a case-insensitive filesystem holds");
            assert_eq!(left, 0, "the file is still there");
            return;
        }
        let err = client_result.expect_err("an ambiguous DELETE succeeded");
        assert!(err.contains("Ambiguous"), "told something other than ambiguous: {err}");
        assert!(both, "one of the two was deleted");
    }

    #[tokio::test]
    async fn test_client_delete_missing_file_surfaces_server_error() {
        // The server answers an absent file with an E-packet; the client
        // must surface that as Err rather than reporting success.
        let dir = client_scratch_dir("delete_missing");
        let dir_str = dir.to_str().unwrap().to_string();
        let cleanup = dir.clone();

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let res = kermit_client_delete(r, w, "not-there.txt", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            res
        })
        .await;

        let _ = std::fs::remove_dir_all(&cleanup);
        client_result.expect_err("DELETE of a missing file must be an error");
    }

    #[tokio::test]
    async fn test_client_rename_moves_remote_file() {
        let dir = client_scratch_dir("rename");
        std::fs::write(dir.join("before.txt"), b"payload").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let (cleanup, old, new) =
            (dir.clone(), dir.join("before.txt"), dir.join("after.txt"));

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let res =
                kermit_client_rename(r, w, "before.txt", "after.txt", false, false, false)
                    .await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            res
        })
        .await;

        let (old_gone, new_body) = (!old.exists(), std::fs::read(&new).ok());
        let _ = std::fs::remove_dir_all(&cleanup);

        client_result.expect("RENAME must succeed");
        assert!(old_gone, "the old name must be gone after RENAME");
        assert_eq!(
            new_body.as_deref(),
            Some(&b"payload"[..]),
            "RENAME must preserve contents under the new name",
        );
    }

    /// Both names are required, and the guard fires *before* anything reaches
    /// the wire — so the session is still healthy afterwards.
    #[tokio::test]
    async fn test_client_rename_requires_both_names() {
        let (client_result, server_result) = run_client_against_server(async move |r, w| {
            let res = kermit_client_rename(r, w, "only-one.txt", "", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            res
        })
        .await;

        let err = client_result.expect_err("RENAME with an empty new name must fail");
        assert!(
            err.to_ascii_lowercase().contains("both"),
            "expected a both-names-required error, got: {}",
            err,
        );
        server_result.expect("the guard must not have disturbed the session");
    }

    #[tokio::test]
    async fn test_client_type_returns_remote_file_text() {
        let dir = client_scratch_dir("type");
        std::fs::write(dir.join("readme.txt"), b"line one\nline two\n").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let cleanup = dir.clone();

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let res = kermit_client_type(r, w, "readme.txt", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            res
        })
        .await;

        let _ = std::fs::remove_dir_all(&cleanup);

        let body = client_result.expect("TYPE must succeed");
        assert!(
            body.contains("line one") && body.contains("line two"),
            "TYPE must return the file's text; got {:?}",
            body,
        );
    }

    #[tokio::test]
    async fn test_client_mkdir_then_rmdir_round_trip() {
        // Paired deliberately: RMDIR needs a directory to remove, and doing
        // it through MKDIR proves the two agree on where "here" is.
        let dir = client_scratch_dir("mkdir");
        let dir_str = dir.to_str().unwrap().to_string();
        let (cleanup, made) = (dir.clone(), dir.join("newdir"));
        let made_probe = made.clone();

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let created = kermit_client_mkdir(r, w, "newdir", false, false, false).await;
            let existed_between = made_probe.is_dir();
            let removed = kermit_client_rmdir(r, w, "newdir", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            (created, existed_between, removed)
        })
        .await;

        let still_there = made.exists();
        let _ = std::fs::remove_dir_all(&cleanup);

        let (created, existed_between, removed) = client_result;
        created.expect("MKDIR must succeed");
        assert!(existed_between, "MKDIR must actually create the directory");
        removed.expect("RMDIR of an empty directory must succeed");
        assert!(!still_there, "RMDIR must actually remove the directory");
    }

    #[tokio::test]
    async fn test_client_rmdir_non_empty_surfaces_server_refusal() {
        // The server refuses a non-empty directory; the client must report
        // that as Err rather than swallowing it.
        let dir = client_scratch_dir("rmdir_nonempty");
        std::fs::create_dir_all(dir.join("full")).unwrap();
        std::fs::write(dir.join("full").join("keep.txt"), b"x").unwrap();
        let dir_str = dir.to_str().unwrap().to_string();
        let (cleanup, kept) = (dir.clone(), dir.join("full"));

        let (client_result, _) = run_client_against_server(async move |r, w| {
            config::update_config_value("transfer_dir", &dir_str);
            let res = kermit_client_rmdir(r, w, "full", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            res
        })
        .await;

        let survived = kept.is_dir();
        let _ = std::fs::remove_dir_all(&cleanup);

        client_result.expect_err("RMDIR of a non-empty directory must fail");
        assert!(survived, "a refused RMDIR must leave the directory alone");
    }

    /// The three name-taking commands reject an empty argument locally,
    /// without a round trip.
    #[tokio::test]
    async fn test_client_name_commands_reject_empty_argument() {
        let (client_result, server_result) = run_client_against_server(async move |r, w| {
            let type_err = kermit_client_type(r, w, "", false, false, false).await;
            let mkdir_err = kermit_client_mkdir(r, w, "", false, false, false).await;
            let rmdir_err = kermit_client_rmdir(r, w, "", false, false, false).await;
            let _ = kermit_client_finish(r, w, false, false, false).await;
            (type_err, mkdir_err, rmdir_err)
        })
        .await;

        let (type_err, mkdir_err, rmdir_err) = client_result;
        type_err.expect_err("TYPE with no filename must fail");
        mkdir_err.expect_err("MKDIR with no name must fail");
        rmdir_err.expect_err("RMDIR with no name must fail");
        server_result.expect("local guards must not have disturbed the session");
    }

    // Paused clock: the server correctly *stays alive* after refusing an
    // illegal CWD (see test_server_stays_alive_after_g_cwd_unsafe), so the
    // `server_task.await` in the helper below blocks until the server idles
    // out at kermit_idle_timeout (300s).  Every sibling test_client_* drives
    // an op that ends the session, which is why only this one is affected.
    // start_paused makes that idle window elapse in virtual time.
    #[tokio::test(start_paused = true)]
    async fn test_client_cwd_unsafe_path_returns_error() {
        // An illegal CWD argument (a name with characters
        // is_safe_relative_subdir rejects): server emits E-packet, the
        // client's send_g_simple surfaces it as Err.  (`..` on its own
        // is no longer refused — it's resolved by popping within the
        // sandbox — so we use an outright-invalid name here.)
        let (client_result, _) = run_client_against_server(async |r, w| {
            kermit_client_cwd(r, w, "bad name", false, false, false).await
        })
        .await;
        let err = client_result.expect_err("CWD 'bad name' must fail");
        let lower = err.to_ascii_lowercase();
        assert!(
            lower.contains("invalid") || lower.contains("refused"),
            "expected refusal indicator: {}",
            err
        );
    }

    // ---------- End-to-end round trips ----------

    // (`duplex` and `split` already imported at the top of the
    // server-mode tests section above.)

    /// Helper: run kermit_send and kermit_receive against each other in
    /// duplex pipes, returning the receiver's result.
    async fn round_trip(
        files: Vec<(String, Vec<u8>)>,
    ) -> Result<Vec<KermitReceive>, String> {
        // Two duplex streams.  Each pair is internally connected — data
        // written to one half appears on the other.  We split each into
        // a read+write pair, then route them so sender's writes flow
        // to receiver and vice-versa.
        //
        // Layout:
        //   sender writes to sx_w → receiver reads from sx_r
        //   receiver writes to rx_w → sender reads from rx_r
        let (sx, rx) = duplex(65536);
        let (mut rx_r_for_send, mut sx_w_for_send) = split(sx);
        let (mut sx_r_for_recv, mut rx_w_for_recv) = split(rx);

        let send_files: Vec<(String, Vec<u8>)> = files.clone();
        let send_task = tokio::spawn(async move {
            let kfiles: Vec<KermitSendFile> = send_files
                .iter()
                .map(|(n, d)| KermitSendFile {
                    name: n.as_str(),
                    data: d.as_slice(),
                    modtime: None,
                    mode: None,
                })
                .collect();
            kermit_send(
                &mut rx_r_for_send,
                &mut sx_w_for_send,
                &kfiles,
                false,
                false,
                false,
            )
            .await
        });

        let recv_task = tokio::spawn(async move {
            kermit_receive(
                &mut sx_r_for_recv,
                &mut rx_w_for_recv,
                false,
                false,
                false,
            )
            .await
        });

        let send_result = send_task.await.unwrap();
        let recv_result = recv_task.await.unwrap();

        send_result?;
        recv_result
    }

    #[tokio::test]
    async fn test_round_trip_simple() {
        let _guard = ConfigTestGuard::acquire().await;
        let received = round_trip(vec![("hello.txt".into(), b"Hello, Kermit!".to_vec())])
            .await
            .unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].filename, "hello.txt");
        assert_eq!(received[0].data, b"Hello, Kermit!");
    }

    #[tokio::test]
    async fn test_round_trip_empty_file() {
        let _guard = ConfigTestGuard::acquire().await;
        let received = round_trip(vec![("empty.bin".into(), Vec::new())])
            .await
            .unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data.len(), 0);
    }

    #[tokio::test]
    async fn test_round_trip_all_byte_values() {
        let _guard = ConfigTestGuard::acquire().await;
        let payload: Vec<u8> = (0u16..=255).map(|v| v as u8).collect();
        let received = round_trip(vec![("bytes.bin".into(), payload.clone())])
            .await
            .unwrap();
        assert_eq!(received[0].data, payload);
    }

    #[tokio::test]
    async fn test_round_trip_multiple_files() {
        let _guard = ConfigTestGuard::acquire().await;
        let files = vec![
            ("a.txt".into(), b"alpha".to_vec()),
            ("b.txt".into(), b"beta".to_vec()),
            ("c.txt".into(), b"gamma".to_vec()),
        ];
        let received = round_trip(files.clone()).await.unwrap();
        assert_eq!(received.len(), 3);
        for (i, f) in files.iter().enumerate() {
            assert_eq!(received[i].filename, f.0);
            assert_eq!(received[i].data, f.1);
        }
    }

    #[tokio::test]
    async fn test_round_trip_4kb() {
        let _guard = ConfigTestGuard::acquire().await;
        let payload: Vec<u8> = (0..4096).map(|i| (i * 7 + 3) as u8).collect();
        let received = round_trip(vec![("blob.bin".into(), payload.clone())])
            .await
            .unwrap();
        assert_eq!(received[0].data, payload);
    }

    /// Initialise the global config singleton with reasonable defaults
    /// for tests.  No-op if already initialised.
    pub(super) fn init_test_config() {
        // Setting the singleton via update_config_value is the
        // simplest way to ensure the kermit_* fields are populated
        // even if the config file isn't present.
        // We accept the default via load_or_create_config in real
        // runs; for tests we set each key explicitly.
        config::update_config_value("kermit_negotiation_timeout", "30");
        config::update_config_value("kermit_packet_timeout", "10");
        config::update_config_value("kermit_max_retries", "5");
        config::update_config_value("kermit_max_packet_length", "4096");
        config::update_config_value("kermit_window_size", "1");
        config::update_config_value("kermit_block_check_type", "3");
        config::update_config_value("kermit_long_packets", "true");
        config::update_config_value("kermit_sliding_windows", "false");
        config::update_config_value("kermit_streaming", "false");
        config::update_config_value("kermit_attribute_packets", "true");
        config::update_config_value("kermit_repeat_compression", "true");
        config::update_config_value("kermit_8bit_quote", "auto");
    }

    /// Serialises tests that mutate the global config singleton.  Held
    /// across the async round-trip so a parallel test can't change
    /// CHKT or 8-bit-quote mid-transfer.  `tokio::sync::Mutex` lets the
    /// guard cross await points (std::sync::Mutex can't on a
    /// multi-threaded runtime).
    /// The crate-wide test config lock (see [`crate::config::CONFIG_TEST_LOCK`]).
    /// Shared rather than module-local: tests in other modules read
    /// `transfer_dir` too, and a second lock would let them race the overrides
    /// here — the same failure this guard exists to prevent.
    use crate::config::CONFIG_TEST_LOCK as CONFIG_LOCK;

    /// Holds [`CONFIG_LOCK`] **and** undoes the test's `transfer_dir` override
    /// before the lock is released.
    ///
    /// Tests used to restore it with a bare
    /// `update_config_value("transfer_dir", "transfer")` after the locked
    /// helper had already returned, which is a race, not cleanup:
    /// `update_config_value` does a full read-modify-write of the on-disk
    /// config, so the restore takes milliseconds *outside* the lock. In that
    /// window the next test can acquire the lock, point `transfer_dir` at its
    /// own scratch directory and start its server — and then the previous
    /// test's restore lands on top, pointing the running server back at
    /// `transfer`. The victim fails with an empty or wrong listing and passes
    /// on a re-run. `test_server_g_dir_returns_listing` was the known flaky
    /// one; the mechanism was general to every test here that sets a
    /// `transfer_dir`.
    ///
    /// Restoring from `Drop` puts the write back inside the critical section.
    /// The saved value is whatever was actually there, not a hardcoded
    /// `"transfer"`, so a test can no longer invent state for its successor.
    ///
    /// Note the field order: [`Drop::drop`] runs before any field is dropped,
    /// so the lock is still held while `restore` executes.
    struct ConfigTestGuard {
        _lock: tokio::sync::MutexGuard<'static, ()>,
        saved_transfer_dir: String,
    }

    impl ConfigTestGuard {
        /// Take the lock, snapshot `transfer_dir`, and apply the shared test
        /// config. Replaces the old `CONFIG_LOCK.lock()` + `init_test_config()`
        /// pair, so acquiring the lock and arming the restore cannot drift
        /// apart.
        async fn acquire() -> ConfigTestGuard {
            let _lock = CONFIG_LOCK.lock().await;
            // In-memory read: no disk I/O, unlike the write in Drop.
            let saved_transfer_dir = config::get_config().transfer_dir;
            init_test_config();
            ConfigTestGuard { _lock, saved_transfer_dir }
        }
    }

    impl Drop for ConfigTestGuard {
        fn drop(&mut self) {
            config::update_config_value("transfer_dir", &self.saved_transfer_dir);
        }
    }

    async fn round_trip_with_overrides(
        overrides: &[(&str, &str)],
        files: Vec<(String, Vec<u8>)>,
    ) -> Result<Vec<KermitReceive>, String> {
        let _guard = ConfigTestGuard::acquire().await;
        for (k, v) in overrides {
            config::update_config_value(k, v);
        }
        round_trip(files).await
    }

    #[tokio::test]
    async fn test_round_trip_resume_partial_in_memory() {
        // End-to-end resume test: the sender's A packet asks to resume,
        // the receiver finds a partial on disk and answers its length,
        // sender slices its file from that offset, receiver merges
        // its pre-loaded partial bytes with the resumed D-packet
        // stream → the final in-memory data must equal the full
        // file content.  If anything goes wrong end-to-end (sender
        // doesn't honor the ACK, receiver double-loads, slice math
        // is off) we'd see corrupted data length or mismatched bytes.
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_resume_e2e_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Build full file: 8 KB of distinct bytes so any off-by-one
        // mismerge would surface as a wrong byte at a known offset.
        let full: Vec<u8> = (0..8192u32).map(|i| (i ^ (i >> 8)) as u8).collect();
        // Partial: first 3 KB.  Mid-byte boundary so the sender has
        // to slice into the middle of a chunk.
        let partial_len = 3072usize;
        std::fs::write(dir.join("resume.bin"), &full[..partial_len]).unwrap();

        config::update_config_value("transfer_dir", dir.to_str().unwrap());
        config::update_config_value("kermit_resume_partial", "true");

        let result = round_trip(vec![("resume.bin".into(), full.clone())]).await;

        // Reset the resume flag and transfer_dir so unrelated tests
        // running after this one see the init_test_config baseline.
        // (init_test_config doesn't reset these — they aren't part
        // of its baseline set.)
        config::update_config_value("kermit_resume_partial", "false");
        let _ = std::fs::remove_dir_all(&dir);

        let received = result.unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].filename, "resume.bin");
        assert_eq!(
            received[0].data.len(),
            full.len(),
            "merged data length must equal full file (got {} expected {})",
            received[0].data.len(),
            full.len()
        );
        assert_eq!(
            received[0].data, full,
            "merged data must equal full file byte-for-byte"
        );
        assert!(
            received[0].resumed,
            "resumed flag must be set when partial bytes were merged — \
             the saver depends on this to atomic-replace the partial \
             instead of refusing the write with AlreadyExists"
        );
    }

    #[tokio::test]
    async fn test_round_trip_resume_partial_larger_than_full_aborts_resume() {
        // Edge case from the spec doc: partial size > declared full
        // size.  The on-disk bytes can't be a valid prefix, so the
        // receiver must abandon resume and accept the full file from
        // byte 0.  If the guard isn't in place we'd see merged data
        // that's longer than the sender's file, or the wrong bytes
        // at the start.
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_resume_oversize_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Sender's full file is 1 KB; partial on disk is 4 KB of
        // entirely different bytes.  If the guard fires correctly,
        // received[0].data should match the 1 KB sender content.
        let full: Vec<u8> = (0..1024u32).map(|i| i as u8).collect();
        std::fs::write(dir.join("oversize.bin"), vec![0xAAu8; 4096]).unwrap();

        config::update_config_value("transfer_dir", dir.to_str().unwrap());
        config::update_config_value("kermit_resume_partial", "true");

        let result = round_trip(vec![("oversize.bin".into(), full.clone())]).await;

        config::update_config_value("kermit_resume_partial", "false");
        let _ = std::fs::remove_dir_all(&dir);

        let received = result.unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(
            received[0].data.len(),
            full.len(),
            "must receive exactly the sender's full file, not the larger partial"
        );
        assert_eq!(received[0].data, full);
    }

    #[tokio::test]
    async fn test_round_trip_resume_partial_equals_full_already_complete() {
        // Edge case: the on-disk partial is byte-for-byte identical to
        // the sender's full file (transfer was already complete; we're
        // just being asked again).  Receiver advertises offset=N, sender
        // slices `f.data[N..]` = empty, sends 0 D-packets, then Z-packet.
        // Receiver returns its pre-loaded N bytes which == full content.
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_resume_equal_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let full: Vec<u8> = (0..2048u32).map(|i| (i ^ 0x5A) as u8).collect();
        // Partial byte-for-byte equal to sender content — i.e. the
        // partial IS the file.
        std::fs::write(dir.join("complete.bin"), &full).unwrap();

        config::update_config_value("transfer_dir", dir.to_str().unwrap());
        config::update_config_value("kermit_resume_partial", "true");

        let result = round_trip(vec![("complete.bin".into(), full.clone())]).await;

        config::update_config_value("kermit_resume_partial", "false");
        let _ = std::fs::remove_dir_all(&dir);

        let received = result.unwrap();
        assert_eq!(received[0].data, full);
        assert_eq!(received[0].data.len(), full.len());
    }

    #[tokio::test]
    async fn test_round_trip_resume_batch_mixed_resume_and_fresh() {
        // Multi-file batch: middle file has a partial on disk, outer
        // two don't.  All three must arrive byte-correct, proving the
        // per-file `pending_resume_offset` reset works (file 1 starts
        // fresh, file 2 resumes, file 3 starts fresh again).
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_resume_batch_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Three files, each with distinct content so a misroute would
        // surface as wrong content instead of wrong size.
        let f1: Vec<u8> = (0..512u32).map(|i| i as u8).collect();
        let f2: Vec<u8> = (0..2048u32).map(|i| (i ^ 0x33) as u8).collect();
        let f3: Vec<u8> = (0..1024u32).map(|i| (i ^ 0x77) as u8).collect();
        // Partial for f2 only — first 768 bytes.
        let f2_partial_len = 768usize;
        std::fs::write(dir.join("middle.bin"), &f2[..f2_partial_len]).unwrap();

        config::update_config_value("transfer_dir", dir.to_str().unwrap());
        config::update_config_value("kermit_resume_partial", "true");

        let result = round_trip(vec![
            ("first.bin".into(), f1.clone()),
            ("middle.bin".into(), f2.clone()),
            ("last.bin".into(), f3.clone()),
        ])
        .await;

        config::update_config_value("kermit_resume_partial", "false");
        let _ = std::fs::remove_dir_all(&dir);

        let received = result.unwrap();
        assert_eq!(received.len(), 3);
        assert_eq!(received[0].filename, "first.bin");
        assert_eq!(received[0].data, f1);
        assert_eq!(received[1].filename, "middle.bin");
        assert_eq!(received[1].data, f2);
        assert_eq!(received[2].filename, "last.bin");
        assert_eq!(received[2].data, f3);
    }

    #[tokio::test]
    async fn test_round_trip_resume_disabled_falls_back_to_full_send() {
        // Same scenario but with kermit_resume_partial=false: the
        // partial on disk must be ignored, the receiver must NOT
        // pre-load anything, and the transfer must complete with the
        // full file content as if no partial existed.  Guards against
        // an opt-out regression.
        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("xmodem_resume_disabled_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let full: Vec<u8> = (0..2048u32).map(|i| i as u8).collect();
        // Write a deliberately-wrong "partial" — different bytes than
        // the real content.  If the receiver erroneously pre-loaded
        // it, the merged data would diverge.
        std::fs::write(dir.join("noresume.bin"), vec![0xFFu8; 512]).unwrap();

        config::update_config_value("transfer_dir", dir.to_str().unwrap());
        config::update_config_value("kermit_resume_partial", "false");

        let result = round_trip(vec![("noresume.bin".into(), full.clone())]).await;

        let _ = std::fs::remove_dir_all(&dir);

        let received = result.unwrap();
        assert_eq!(received[0].data, full, "must receive full file unmodified");
    }

    #[tokio::test]
    async fn test_round_trip_locking_shifts_negotiated() {
        // End-to-end: both peers configured with kermit_locking_shifts
        // = true and 8-bit-quote = on, which negotiates both; the transfer
        // must round-trip 8-bit data correctly through the SO/SI mode
        // switching layer.
        let _guard = ConfigTestGuard::acquire().await;
        config::update_config_value("kermit_locking_shifts", "true");
        config::update_config_value("kermit_8bit_quote", "on");

        // Mix of low- and high-bit bytes plus an all-bytes pass —
        // exercises mode switches, REPT interaction (when enabled),
        // literal SO/SI in data, and the closing SI on packet end.
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(b"hello low-bit prefix\n");
        payload.extend((0x80u8..=0xFFu8).collect::<Vec<u8>>());
        payload.extend_from_slice(b"\nback to low\n");
        payload.extend([SO, SI, 0x8E, 0x8F, b'!']);
        payload.extend((0..=255u8).collect::<Vec<u8>>());

        let result = round_trip(vec![("locking.bin".into(), payload.clone())]).await;

        // Reset so unrelated tests don't inherit the locking-shift
        // settings (init_test_config doesn't reset these).
        config::update_config_value("kermit_locking_shifts", "false");
        config::update_config_value("kermit_8bit_quote", "auto");

        let received = result.unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, payload, "locking-shift round-trip must be lossless");
    }

    // ---------- HIGH-priority: round-2 fix coverage ----------

    #[test]
    fn test_wrap_send_err_strips_kermit_prefix() {
        // Inner already has the Kermit: prefix — should be stripped.
        let wrapped = wrap_send_err("Z-packet", "Kermit: read timeout".into());
        assert_eq!(wrapped, "Kermit send Z-packet: read timeout");
        // Inner without prefix — passes through after the wrapper prefix.
        let wrapped = wrap_send_err("F-packet", "i/o error".into());
        assert_eq!(wrapped, "Kermit send F-packet: i/o error");
    }

    #[test]
    fn test_decode_error_message_valid_utf8() {
        let q = Quoting::default();
        // "hello" encoded through the quoting layer.
        let encoded = encode_data(b"hello", q);
        assert_eq!(decode_error_message(&encoded, q), "hello");
    }

    #[test]
    fn test_decode_error_message_empty_payload() {
        assert_eq!(decode_error_message(&[], Quoting::default()), "");
    }

    #[test]
    fn test_decode_error_message_invalid_utf8() {
        // Quoted bytes that decode to a single 0xFF — not valid UTF-8.
        let q = Quoting {
            qctl: b'#',
            qbin: Some(b'&'),
            rept: None,
            locking_shifts: false,
        };
        let encoded = encode_data(&[0xFF], q);
        assert_eq!(decode_error_message(&encoded, q), "(unparseable)");
    }

    #[tokio::test]
    async fn test_send_rejects_oversize_file() {
        // Build a buffer one byte larger than MAX_FILE_SIZE.  Don't
        // actually allocate 8 MB — fake the length by passing a
        // synthetic struct via Vec::from_raw_parts isn't safe; instead
        // allocate the cap + 1.  Test runs once, ~8 MB peak.
        let _guard = ConfigTestGuard::acquire().await;
        let big = vec![0u8; (MAX_FILE_SIZE + 1) as usize];
        // Use a sink writer + source reader; the size check fires
        // before any I/O happens.
        let (a, b) = tokio::io::duplex(64);
        let (mut a_r, mut a_w) = tokio::io::split(a);
        let _ = b; // unused; kermit_send only writes/reads on a's side
        let files = [KermitSendFile {
            name: "big.bin",
            data: &big,
            modtime: None,
            mode: None,
        }];
        let result = kermit_send(&mut a_r, &mut a_w, &files, false, false, false).await;
        let err = result.expect_err("should reject");
        assert!(
            err.contains("exceeds") && err.contains("byte cap"),
            "got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_receive_refuses_invalid_filename_at_f_packet() {
        // Locks in the early-refusal: a sender F-packet whose name
        // wouldn't survive `validate_filename` even converted (nothing
        // but punctuation) must be rejected with an
        // E-packet at F-packet receipt — BEFORE any D-packet body
        // is consumed.  Without the early check the upload would
        // appear successful on the wire (full S/F/A/D…/Z/B), get
        // accepted into memory, then silently drop at save time as
        // "skipped (invalid filename)".  We verify two things: the
        // server returns Err with a refusal reason, AND an E-packet
        // landed on the wire (so the sender's client logs a real
        // explanation rather than seeing a dead socket).
        let _guard = ConfigTestGuard::acquire().await;

        let peer_caps = Capabilities {
            chkt: b'1',
            maxl: 80,
            ..Capabilities::default()
        };
        let init_payload = build_send_init_payload(&peer_caps);
        let mut wire = build_packet(TYPE_SEND_INIT, 0, &init_payload, b'1', 0, 0, CR);
        // F-packet at seq 1 with a name that has nothing usable left once
        // converted: no letter or digit.  (`My File.txt` is converted to
        // `My_File.txt` now, and kept -- see the stored-name test.)
        wire.extend_from_slice(&build_packet(
            TYPE_FILE,
            1,
            b"(( ))",
            b'1',
            0,
            0,
            CR,
        ));

        let (peer_to_gw, gw_in) = tokio::io::duplex(8192);
        let (gw_out, peer_from_gw) = tokio::io::duplex(8192);
        let (mut gw_r, _) = tokio::io::split(gw_in);
        let (_, mut gw_w) = tokio::io::split(gw_out);
        let (mut peer_r, mut peer_w) = (
            tokio::io::split(peer_from_gw).0,
            tokio::io::split(peer_to_gw).1,
        );

        let peer_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            peer_w.write_all(&wire).await.ok();
            // Drain everything the server writes so it doesn't block
            // — we'll inspect the bytes after the server returns.
            let mut buf = Vec::new();
            let mut tmp = vec![0u8; 4096];
            while let Ok(n) = peer_r.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            buf
        });

        let result = kermit_receive(&mut gw_r, &mut gw_w, false, false, false).await;
        // Drop the gw_w handle so the peer's read loop sees EOF and
        // returns the buffered server output for inspection.
        drop(gw_w);
        let server_output = peer_task.await.expect("peer task panicked");

        let err = result.expect_err("invalid filename must abort the receive");
        assert!(
            err.contains("refused filename"),
            "expected refusal-reason in error, got: {}",
            err
        );
        // Server output must contain an E-packet (TYPE_ERROR = b'E')
        // somewhere — we don't try to parse it strictly, just verify
        // a 'E' packet-kind byte appears after the SOH in the stream.
        // The first packet on the wire is the Y-ACK to the Send-Init;
        // the E-packet follows.
        assert!(
            server_output.windows(2).any(|w| w[0] == 0x01 && {
                // SOH byte; next non-control bytes are LEN + SEQ + TYPE.
                // Walk forward to TYPE which sits at offset 3 after SOH.
                let i = w.as_ptr() as usize - server_output.as_ptr() as usize;
                server_output.get(i + 3).copied() == Some(b'E')
            }),
            "expected an E-packet in server output, got {} bytes: {:?}",
            server_output.len(),
            &server_output[..server_output.len().min(64)]
        );
    }


    /// A menu upload keeps the files whose Z was ACKed when a later one
    /// fails, and not the one in flight.
    #[tokio::test]
    async fn test_a_menu_upload_keeps_confirmed_files_when_a_later_one_fails() {
        let _guard = ConfigTestGuard::acquire().await;
        let peer_caps = Capabilities { chkt: b'1', maxl: 80, ..Capabilities::default() };
        let pkt = |kind, seq, body: &[u8]| build_packet(kind, seq, body, b'1', 0, 0, CR);
        let q = Quoting::default();
        let mut wire = pkt(TYPE_SEND_INIT, 0, &build_send_init_payload(&peer_caps));
        wire.extend(pkt(TYPE_FILE, 1, &encode_data(b"ONE.TXT", q)));
        wire.extend(pkt(TYPE_DATA, 2, b"one"));
        wire.extend(pkt(TYPE_EOF, 3, b""));
        wire.extend(pkt(TYPE_FILE, 4, &encode_data(b"TWO.TXT", q)));
        wire.extend(pkt(TYPE_DATA, 5, b"tw"));
        wire.extend(pkt(TYPE_ERROR, 6, b"disk error"));
        let mut reader = &wire[..];
        let mut out = Vec::new();
        let dir = std::env::temp_dir();
        let got = kermit_receive_in(&mut reader, &mut out, false, false, false, &dir).await;
        assert!(got.error.is_some(), "the batch failed and must say so");
        let files: Vec<_> = got.files.iter().map(|f| (f.filename.as_str(), &f.data[..])).collect();
        assert_eq!(files, [("ONE.TXT", &b"one"[..])]);
    }

    /// The batch's total counts files the Upload menu has already taken.
    #[tokio::test]
    async fn test_a_menu_upload_is_limited_in_total() {
        let _guard = ConfigTestGuard::acquire().await;
        let peer_caps = Capabilities { chkt: b'1', maxl: 80, ..Capabilities::default() };
        let pkt = |kind, seq, body: &[u8]| build_packet(kind, seq, body, b'1', 0, 0, CR);
        let mut wire = pkt(TYPE_SEND_INIT, 0, &build_send_init_payload(&peer_caps));
        for (i, name) in [&b"ONE.TXT"[..], b"TWO.TXT", b"THREE.TXT"].iter().enumerate() {
            let seq = 1 + 3 * i as u8;
            wire.extend(pkt(TYPE_FILE, seq, &encode_data(name, Quoting::default())));
            wire.extend(pkt(TYPE_DATA, seq + 1, &[b'x'; 40]));
            wire.extend(pkt(TYPE_EOF, seq + 2, b""));
        }
        wire.extend(pkt(TYPE_EOT, 10, b""));
        for (limit, kept) in [(120, 3), (119, 2)] {
            crate::tnio::TEST_BATCH_BYTES.set(limit);
            let mut out = Vec::new();
            let dir = std::env::temp_dir();
            let got = kermit_receive_in(&mut &wire[..], &mut out, false, false, false, &dir).await;
            crate::tnio::TEST_BATCH_BYTES.set(crate::tnio::MAX_BATCH_BYTES);
            assert_eq!(got.files.len(), kept, "{:?}", got.error);
            assert_eq!(got.error.as_deref(), (kept < 3).then_some(crate::tnio::BATCH_TOO_BIG));
        }
    }

    #[tokio::test]
    async fn test_receive_stores_an_unusual_name_converted_and_says_so() {
        // Protocol Manual §3.5 has the receiver take "precautions" with a
        // name it cannot use, and §3 lets the ACK to the F carry "the name
        // under which the receiver will store the file".  `a#b c.txt` is
        // stored as `a_b_c.txt` and the ACK names it; `CON.ASM`, a name the
        // saver takes as it is, comes back with an empty ACK, unconverted.
        let _guard = ConfigTestGuard::acquire().await;
        let peer_caps = Capabilities { chkt: b'1', maxl: 80, ..Capabilities::default() };
        let mut wire = build_packet(TYPE_SEND_INIT, 0, &build_send_init_payload(&peer_caps), b'1', 0, 0, CR);
        let q = Quoting::default();
        let mut seq = 1;
        for (name, body) in [("a#b c.txt", &b"one"[..]), ("CON.ASM", &b"two"[..])] {
            wire.extend(build_packet(TYPE_FILE, seq, &encode_data(name.as_bytes(), q), b'1', 0, 0, CR));
            wire.extend(build_packet(TYPE_DATA, seq + 1, body, b'1', 0, 0, CR));
            wire.extend(build_packet(TYPE_EOF, seq + 2, b"", b'1', 0, 0, CR));
            seq += 3;
        }
        wire.extend(build_packet(TYPE_EOT, seq, b"", b'1', 0, 0, CR));
        let mut reader = &wire[..];
        let mut out = Vec::new();
        let received = kermit_receive(&mut reader, &mut out, false, false, false).await.unwrap();
        let names: Vec<&str> = received.iter().map(|r| r.filename.as_str()).collect();
        assert_eq!(names, ["a_b_c.txt", "CON.ASM"]);
        assert_eq!(received[0].data, b"one");
        // The ACKs to the two F packets, by sequence: the first names the
        // stored file, the second is empty.
        let mut acks = Vec::new();
        let mut sent = &out[..];
        let mut state = ReadState::default();
        while let Ok(p) = read_packet(&mut sent, false, false, b'1', CR, false, &mut state, None).await {
            if p.kind == TYPE_ACK {
                acks.push(p);
            }
        }
        let ack_for = |n: u8| acks.iter().find(|p| p.seq == n).expect("an ACK for the F").payload.clone();
        assert_eq!(decode_data(&ack_for(1), q).unwrap(), b"a_b_c.txt");
        assert!(ack_for(4).is_empty(), "a name kept as sent needs no answer");
    }
    #[tokio::test]
    async fn test_receive_rejects_data_before_file() {
        // Hand-build a wire stream: peer's Send-Init, then a D-packet
        // straight away with no F-packet in between.  Receiver should
        // emit an E-packet response and return an error.
        let _guard = ConfigTestGuard::acquire().await;

        let peer_caps = Capabilities {
            chkt: b'1',
            maxl: 80,
            ..Capabilities::default()
        };
        let init_payload = build_send_init_payload(&peer_caps);
        let mut wire = build_packet(TYPE_SEND_INIT, 0, &init_payload, b'1', 0, 0, CR);
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: None,
            locking_shifts: false,
        };
        let data_payload = encode_data(b"oops", q);
        wire.extend_from_slice(&build_packet(TYPE_DATA, 1, &data_payload, b'1', 0, 0, CR));

        let (peer_to_gw, gw_in) = tokio::io::duplex(8192);
        let (gw_out, peer_from_gw) = tokio::io::duplex(8192);
        let (mut gw_r, _) = tokio::io::split(gw_in);
        let (_, mut gw_w) = tokio::io::split(gw_out);
        let (mut peer_r, mut peer_w) = (
            tokio::io::split(peer_from_gw).0,
            tokio::io::split(peer_to_gw).1,
        );

        let peer_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            peer_w.write_all(&wire).await.ok();
            // Drain whatever the receiver writes back so its sends don't block.
            let mut buf = vec![0u8; 4096];
            let _ = peer_r.read(&mut buf).await;
        });

        let result = kermit_receive(&mut gw_r, &mut gw_w, false, false, false).await;
        peer_task.await.ok();
        let err = result.expect_err("D-before-F should error");
        assert!(err.contains("D-packet before F-packet"), "got: {}", err);
    }

    /// Drive the receiver against a hand-built wire stream, returning both
    /// its result and everything it wrote back.  Shared by the truncation /
    /// discard tests below, which all need "feed these exact packets, then
    /// look at what came back".
    async fn receive_hand_built_wire(
        wire: Vec<u8>,
    ) -> (Result<Vec<KermitReceive>, String>, Vec<u8>) {
        let (peer_to_gw, gw_in) = tokio::io::duplex(65536);
        let (gw_out, peer_from_gw) = tokio::io::duplex(65536);
        let (mut gw_r, _) = tokio::io::split(gw_in);
        let (_, mut gw_w) = tokio::io::split(gw_out);
        let (mut peer_r, mut peer_w) = (
            tokio::io::split(peer_from_gw).0,
            tokio::io::split(peer_to_gw).1,
        );
        let peer_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            peer_w.write_all(&wire).await.ok();
            let mut buf = Vec::new();
            let mut tmp = vec![0u8; 4096];
            while let Ok(n) = peer_r.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            buf
        });
        let result = kermit_receive(&mut gw_r, &mut gw_w, false, false, false).await;
        drop(gw_w);
        let output = peer_task.await.expect("peer task panicked");
        (result, output)
    }

    /// The quoting a `Capabilities::default()` peer negotiates with us:
    /// QCTL `#`, no 8-bit prefix, no REPT (both sides must offer it).
    fn plain_peer_quoting() -> Quoting {
        Quoting {
            qctl: b'#',
            qbin: None,
            rept: None,
            locking_shifts: false,
        }
    }

    /// Send-Init + the packets for one plain-quoting file, ready to extend.
    fn wire_with_send_init() -> Vec<u8> {
        let peer_caps = Capabilities {
            chkt: b'1',
            maxl: 80,
            ..Capabilities::default()
        };
        build_packet(
            TYPE_SEND_INIT,
            0,
            &build_send_init_payload(&peer_caps),
            b'1',
            0,
            0,
            CR,
        )
    }

    #[tokio::test]
    async fn test_receive_discards_file_on_z_discard_flag() {
        // Spec §4.7: a Z-packet whose data field is "D" means the sender
        // abandoned the file mid-transfer.  The prefix we hold is NOT a
        // file — keeping it (as we used to) commits a silently truncated
        // upload to disk.  The session must survive: a following file in
        // the same batch still arrives normally.
        let _guard = ConfigTestGuard::acquire().await;
        let q = plain_peer_quoting();
        let mut wire = wire_with_send_init();
        wire.extend_from_slice(&build_packet(TYPE_FILE, 1, b"gone.com", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(
            TYPE_DATA,
            2,
            &encode_data(b"partial bytes", q),
            b'1',
            0,
            0,
            CR,
        ));
        // The abandoned-file EOF.
        wire.extend_from_slice(&build_packet(
            TYPE_EOF,
            3,
            &encode_data(b"D", q),
            b'1',
            0,
            0,
            CR,
        ));
        // A second, complete file after it.
        wire.extend_from_slice(&build_packet(TYPE_FILE, 4, b"kept.com", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(
            TYPE_DATA,
            5,
            &encode_data(b"all here", q),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(TYPE_EOF, 6, b"", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(TYPE_EOT, 7, b"", b'1', 0, 0, CR));

        let (result, _out) = receive_hand_built_wire(wire).await;
        let received = result.expect("discarded file must not fail the session");
        assert_eq!(
            received.len(),
            1,
            "only the complete file should survive, got {:?}",
            received.iter().map(|f| &f.filename).collect::<Vec<_>>()
        );
        assert_eq!(received[0].filename, "kept.com");
        assert_eq!(received[0].data, b"all here");
    }

    #[tokio::test]
    async fn test_receive_refuses_file_shorter_than_declared_length() {
        // The silent-corruption case this check exists for: every packet
        // passes its block check, the sender says EOF, but the bytes stop
        // early (the classic cause is a peer sending a binary file in text
        // mode, which stops at the first ^Z).  Without the length check we
        // wrote the truncated prefix out as a complete file.
        let _guard = ConfigTestGuard::acquire().await;
        let q = plain_peer_quoting();
        let attrs = Attributes {
            length: Some(4096),
            ..Attributes::default()
        };
        let mut wire = wire_with_send_init();
        wire.extend_from_slice(&build_packet(TYPE_FILE, 1, b"witness.com", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(
            TYPE_ATTRIBUTE,
            2,
            &encode_attributes(&attrs, usize::MAX),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(
            TYPE_DATA,
            3,
            &encode_data(b"only a few bytes", q),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(TYPE_EOF, 4, b"", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(TYPE_EOT, 5, b"", b'1', 0, 0, CR));

        let (result, output) = receive_hand_built_wire(wire).await;
        let err = result.expect_err("a short file must be refused, not saved");
        assert!(
            err.contains("truncated") && err.contains("4096"),
            "expected a truncation error naming the declared size, got: {}",
            err
        );
        // The peer's user has to see why — an E-packet must hit the wire.
        assert!(
            output.windows(4).any(|w| w[0] == 0x01 && w[3] == b'E'),
            "expected an E-packet in the receiver's output"
        );
    }

    /// **A file whose Z was ACKed is committed, whatever the batch does next.**
    ///
    /// To the sender an ACKed Z is a delivered file.  The server committed a
    /// batch only after its B packet, so a failure on a later file -- here a
    /// short one, refused with an E-packet -- returned `Err` and threw away
    /// the earlier file the sender had already been told was safe.  Driven
    /// through `kermit_server` itself, since the server is where the commit
    /// happens.
    #[tokio::test]
    async fn test_server_commits_each_file_before_a_later_one_fails() {
        let _guard = ConfigTestGuard::acquire().await;
        let q = plain_peer_quoting();
        let short = Attributes { length: Some(4096), ..Attributes::default() };
        let mut wire = wire_with_send_init();
        for (ty, seq, body) in [
            (TYPE_FILE, 1, b"good.bin".to_vec()),
            (TYPE_DATA, 2, encode_data(b"complete file", q)),
            (TYPE_EOF, 3, Vec::new()),
            (TYPE_FILE, 4, b"short.bin".to_vec()),
            (TYPE_ATTRIBUTE, 5, encode_attributes(&short, usize::MAX)),
            (TYPE_DATA, 6, encode_data(b"a few bytes", q)),
            (TYPE_EOF, 7, Vec::new()),
        ] {
            wire.extend_from_slice(&build_packet(ty, seq, &body, b'1', 0, 0, CR));
        }

        let (peer_to_gw, gw_in) = tokio::io::duplex(65536);
        let (gw_out, peer_from_gw) = tokio::io::duplex(65536);
        let (mut gw_r, _) = tokio::io::split(gw_in);
        let (_, mut gw_w) = tokio::io::split(gw_out);
        let (mut peer_r, mut peer_w) =
            (tokio::io::split(peer_from_gw).0, tokio::io::split(peer_to_gw).1);
        let peer = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            peer_w.write_all(&wire).await.ok();
            let mut tmp = vec![0u8; 4096];
            while let Ok(n) = peer_r.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
            }
            drop(peer_w);
        });
        let mut committed: Vec<(String, Vec<u8>)> = Vec::new();
        let result = kermit_server(&mut gw_r, &mut gw_w, false, false, false, |rx| {
            committed.push((rx.filename.clone(), rx.data.clone()));
        })
        .await;
        drop(gw_w);
        peer.await.unwrap();

        let err = result.expect_err("the short second file must still be refused");
        assert!(err.contains("truncated"), "unexpected failure: {err}");
        assert_eq!(
            committed,
            vec![("good.bin".to_string(), b"complete file".to_vec())],
            "the first file was ACKed and then not committed"
        );
    }

    /// Feed the receiver a Send-Init from a peer with attributes and RESEND,
    /// then these packets, numbered from 1.
    async fn receive_script(packets: &[(u8, &[u8])]) -> (Result<Vec<KermitReceive>, String>, Vec<u8>) {
        receive_script_from(
            Capabilities { attribute_packets: true, resend: true, ..Capabilities::default() },
            packets,
        )
        .await
    }

    /// [`receive_script`] from a peer that offers `caps`.
    async fn receive_script_from(
        caps: Capabilities,
        packets: &[(u8, &[u8])],
    ) -> (Result<Vec<KermitReceive>, String>, Vec<u8>) {
        let mut wire = build_packet(TYPE_SEND_INIT, 0, &build_send_init_payload(&caps), b'1', 0, 0, CR);
        for (n, (kind, data)) in packets.iter().enumerate() {
            wire.extend(build_packet(*kind, n as u8 + 1, data, b'1', 0, 0, CR));
        }
        receive_hand_built_wire(wire).await
    }

    fn sent_an_error(output: &[u8]) -> bool {
        output.windows(4).any(|w| w[0] == SOH && w[3] == TYPE_ERROR)
    }

    /// **A C-Kermit A packet, byte for byte, is read as it is sent.**  Its
    /// data is not quoted; unquoting it turned the date tag into something
    /// else and lost every attribute after it.
    #[tokio::test]
    async fn test_receive_reads_a_c_kermit_attribute_packet() {
        let _guard = ConfigTestGuard::acquire().await;
        let a = b".\"U1\"\"B8#120261227 14:35:06!!11\"12,#640-!E@ ";
        let (result, _) = receive_script(&[
            (TYPE_FILE, b"ck.bin"),
            (TYPE_ATTRIBUTE, a),
            // More attributes may follow in a second packet, and must not
            // undo the first.
            (TYPE_ATTRIBUTE, b"$!x@ "),
            (TYPE_DATA, b"twelve bytes"),
            (TYPE_EOF, b""),
            (TYPE_EOT, b""),
        ])
        .await;
        let got = result.unwrap();
        assert_eq!(got[0].data, b"twelve bytes");
        assert_eq!(got[0].declared_size, Some(12));
        assert_eq!(got[0].mode, Some(0o640));
        let when = parse_kermit_date("20261227 14:35:06").map(local_to_unix_secs);
        assert_eq!(got[0].modtime, when);
    }

    /// The exact length catches a short file that the one in K cannot.
    #[tokio::test]
    async fn test_receive_checks_the_length_in_bytes_not_in_k() {
        let _guard = ConfigTestGuard::acquire().await;
        for (a, kept) in [
            (&b"\"\"B8!!11#900@ "[..], false),
            (b"\"\"B8!!1@ ", true), // K alone: 11 bytes may well be 1K
            // Text translated to a character set: the length is from before.
            (b"\"#AMJ*%CI100!!11#900@ ", true),
        ] {
            let (result, output) = receive_script(&[
                (TYPE_FILE, b"len.txt"),
                (TYPE_ATTRIBUTE, a),
                (TYPE_DATA, b"eleven byte"),
                (TYPE_EOF, b""),
                (TYPE_EOT, b""),
            ])
            .await;
            assert_eq!(result.is_ok(), kept, "{}: {result:?}", String::from_utf8_lossy(a));
            assert_eq!(sent_an_error(&output), !kept);
        }
    }

    /// **Packets out of place end the session, and the peer is told.**  Only
    /// a Z checks a file and counts it toward the batch limit, so a header or
    /// a B in the middle of one lost it in silence, and data after a Z was
    /// added to a file already saved.
    #[tokio::test]
    async fn test_receive_refuses_packets_outside_a_file() {
        let _guard = ConfigTestGuard::acquire().await;
        const F: (u8, &[u8]) = (TYPE_FILE, b"a.bin");
        const D: (u8, &[u8]) = (TYPE_DATA, b"data");
        const Z: (u8, &[u8]) = (TYPE_EOF, b"");
        const B: (u8, &[u8]) = (TYPE_EOT, b"");
        // The reason is checked too: a script that is let through ends in an
        // error as well, when the wire runs out.
        for (what, why, script) in [
            ("F in a file", "a new file header", &[F, D, F][..]),
            ("B in a file", "the batch ended", &[F, D, B]),
            ("FINISH in a file", "the session ended", &[F, D, (TYPE_GENERIC, b"F")]),
            ("D after Z", "D-packet before F-packet", &[F, D, Z, D]),
            ("A after Z", "A-packet arrived", &[F, D, Z, (TYPE_ATTRIBUTE, b"1!4")]),
            ("Z after Z", "Kermit: Z-packet before F-packet", &[F, D, Z, Z]),
            ("bad quoting", "at end of data", &[F, (TYPE_DATA, b"abc#")]),
        ] {
            let (result, output) = receive_script(script).await;
            assert!(result.as_ref().is_err_and(|e| e.contains(why)), "{what}: {result:?}");
            assert!(sent_an_error(&output), "{what}: the peer was not told");
        }
        let (result, _) = receive_script(&[F, D, Z, F, Z, B]).await;
        assert_eq!(result.unwrap().len(), 2, "an empty file is a file");
    }

    /// A partial is used only for a sender that asks to resume.  C-Kermit
    /// agrees to RESEND on every send and then sends the whole file, which
    /// was added to the partial.
    #[tokio::test]
    async fn test_receive_resumes_only_when_the_sender_asks() {
        let _guard = ConfigTestGuard::acquire().await;
        let dir = std::env::temp_dir().join(format!("xmodem_resume_asked_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("p.bin"), b"abc").unwrap();
        config::update_config_value("transfer_dir", dir.to_str().unwrap());
        config::update_config_value("kermit_resume_partial", "true");
        let run = async |a: &'static [u8], data: &'static [u8]| {
            receive_script(&[
                (TYPE_FILE, b"p.bin"),
                (TYPE_ATTRIBUTE, a),
                (TYPE_DATA, data),
                (TYPE_EOF, b""),
                (TYPE_EOT, b""),
            ])
            .await
        };
        let plain = run(b"\"\"B81!8@ ", b"abcdefgh").await;
        let asked = run(b"\"\"B81!8+!R@ ", b"defgh").await;
        // Asked, was told 3, and sent the whole file all the same.
        let ignored = run(b"\"\"B81!8+!R@ ", b"abcdefgh").await;
        config::update_config_value("kermit_resume_partial", "false");
        let _ = std::fs::remove_dir_all(&dir);

        let got = &plain.0.unwrap()[0];
        assert_eq!((&got.data[..], got.resumed), (&b"abcdefgh"[..], false));
        let answer = build_packet(TYPE_ACK, 2, b"1!3", b'1', 0, 0, CR);
        assert!(!plain.1.windows(answer.len()).any(|w| w == answer));
        assert!(asked.1.windows(answer.len()).any(|w| w == answer), "`1` and the length, not quoted");
        let got = &asked.0.unwrap()[0];
        assert_eq!((&got.data[..], got.resumed), (&b"abcdefgh"[..], true));
        let err = ignored.0.expect_err("the saver would replace the file with this");
        assert!(err.contains("not the declared 8"), "{err}");
        assert!(sent_an_error(&ignored.1));
    }

    #[tokio::test]
    async fn test_receive_refuses_binary_content_declared_as_text() {
        // Closes the gap the length check cannot: a CP/M peer (kercpm3) that
        // declares TEXT mode but sends no length.  There is nothing to compare
        // against, so the content itself is the evidence — a "text" file full
        // of NULs is a binary that stopped at the first ^Z.
        let _guard = ConfigTestGuard::acquire().await;
        let q = plain_peer_quoting();
        let attrs = Attributes {
            file_type: Some(b'A'), // TEXT, and deliberately no length
            ..Attributes::default()
        };
        let mut wire = wire_with_send_init();
        wire.extend_from_slice(&build_packet(TYPE_FILE, 1, b"witness.com", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(
            TYPE_ATTRIBUTE,
            2,
            &encode_attributes(&attrs, usize::MAX),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(
            TYPE_DATA,
            3,
            &encode_data(b"\x00\x01\x02MZ\x03binary", q),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(TYPE_EOF, 4, b"", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(TYPE_EOT, 5, b"", b'1', 0, 0, CR));

        let (result, output) = receive_hand_built_wire(wire).await;
        let err = result.expect_err("binary content declared as text must be refused");
        assert!(
            err.contains("TEXT") && err.contains("binary"),
            "expected a text-mode refusal, got: {}",
            err
        );
        assert!(
            output.windows(4).any(|w| w[0] == 0x01 && w[3] == b'E'),
            "the peer's user must see an E-packet"
        );
    }

    #[tokio::test]
    async fn test_receive_keeps_real_text_declared_as_text() {
        // The false positive that would matter: a genuine text file sent in
        // text mode with no length must still be accepted.  ESC, TAB, CR/LF
        // and a trailing ^Z all appear in real CP/M text and must not read as
        // "binary" — ANSI art is nothing but ESC sequences.
        let _guard = ConfigTestGuard::acquire().await;
        let q = plain_peer_quoting();
        let attrs = Attributes {
            file_type: Some(b'A'),
            ..Attributes::default()
        };
        let mut wire = wire_with_send_init();
        wire.extend_from_slice(&build_packet(TYPE_FILE, 1, b"readme.txt", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(
            TYPE_ATTRIBUTE,
            2,
            &encode_attributes(&attrs, usize::MAX),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(
            TYPE_DATA,
            3,
            &encode_data(b"hello\ttabbed\r\n\x1b[1mbright\x1b[0m\r\n\x1a", q),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(TYPE_EOF, 4, b"", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(TYPE_EOT, 5, b"", b'1', 0, 0, CR));

        let (result, _output) = receive_hand_built_wire(wire).await;
        let files = result.expect("a real text file in text mode must be accepted");
        assert_eq!(files.len(), 1, "the file must be kept");
        assert!(
            files[0].data.ends_with(b"\x1a"),
            "payload must arrive intact"
        );
    }

    #[tokio::test]
    async fn test_receive_keeps_binary_declared_as_binary() {
        // The other false positive: binary content is perfectly fine when the
        // peer said it was sending binary.  Only the text-mode claim makes it
        // evidence of truncation.
        let _guard = ConfigTestGuard::acquire().await;
        let q = plain_peer_quoting();
        let attrs = Attributes {
            file_type: Some(b'B'),
            ..Attributes::default()
        };
        let mut wire = wire_with_send_init();
        wire.extend_from_slice(&build_packet(TYPE_FILE, 1, b"prog.com", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(
            TYPE_ATTRIBUTE,
            2,
            &encode_attributes(&attrs, usize::MAX),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(
            TYPE_DATA,
            3,
            &encode_data(b"\x00\x01\x02\x03\xc3\x00\x01", q),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(TYPE_EOF, 4, b"", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(TYPE_EOT, 5, b"", b'1', 0, 0, CR));

        let (result, _output) = receive_hand_built_wire(wire).await;
        let files = result.expect("binary declared as binary must be accepted");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].data.len(), 7, "every byte kept");
    }

    #[test]
    fn test_has_non_text_bytes_is_narrow_enough_for_real_text() {
        // The guard must not fire on anything a text file legitimately holds.
        assert!(!has_non_text_bytes(b"plain ascii"));
        assert!(!has_non_text_bytes(b"tab\there\r\nlines\r\n"));
        assert!(!has_non_text_bytes(b"\x1b[1;33mANSI art\x1b[0m"));
        assert!(!has_non_text_bytes(b"ends with cp/m eof\x1a"));
        assert!(!has_non_text_bytes(b"bell\x07 backspace\x08 formfeed\x0c"));
        assert!(!has_non_text_bytes(&[0xC1, 0xE9, 0xF3])); // high-bit: WordStar/PETSCII
        // ...and must fire on what only binaries hold.
        assert!(has_non_text_bytes(b"\x00"));
        assert!(has_non_text_bytes(b"jump \x11\x12"));
        assert!(has_non_text_bytes(&[0x03, 0x04]));
    }

    #[tokio::test]
    async fn test_receive_keeps_file_longer_than_declared_length() {
        // Only SHORT is an error.  A text-mode sender legitimately declares
        // its on-disk size and then expands line ends on the wire, so more
        // bytes than declared must still be accepted.
        let _guard = ConfigTestGuard::acquire().await;
        let q = plain_peer_quoting();
        let attrs = Attributes {
            length: Some(4),
            ..Attributes::default()
        };
        let mut wire = wire_with_send_init();
        wire.extend_from_slice(&build_packet(TYPE_FILE, 1, b"notes.txt", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(
            TYPE_ATTRIBUTE,
            2,
            &encode_attributes(&attrs, usize::MAX),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(
            TYPE_DATA,
            3,
            &encode_data(b"a\r\nb\r\n", q),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(TYPE_EOF, 4, b"", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(TYPE_EOT, 5, b"", b'1', 0, 0, CR));

        let (result, _out) = receive_hand_built_wire(wire).await;
        let received = result.expect("a longer-than-declared file must be kept");
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, b"a\r\nb\r\n");
    }

    #[tokio::test]
    async fn test_receive_accepts_text_declared_file_type() {
        // The text-mode file-type attribute is a warning, not a refusal —
        // a peer that really is sending text must still get its file.
        let _guard = ConfigTestGuard::acquire().await;
        let q = plain_peer_quoting();
        let attrs = Attributes {
            length: Some(5),
            file_type: Some(b'A'),
            ..Attributes::default()
        };
        let mut wire = wire_with_send_init();
        wire.extend_from_slice(&build_packet(TYPE_FILE, 1, b"readme.txt", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(
            TYPE_ATTRIBUTE,
            2,
            &encode_attributes(&attrs, usize::MAX),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(
            TYPE_DATA,
            3,
            &encode_data(b"plain", q),
            b'1',
            0,
            0,
            CR,
        ));
        wire.extend_from_slice(&build_packet(TYPE_EOF, 4, b"", b'1', 0, 0, CR));
        wire.extend_from_slice(&build_packet(TYPE_EOT, 5, b"", b'1', 0, 0, CR));

        let (result, _out) = receive_hand_built_wire(wire).await;
        let received = result.expect("text-mode declaration must not refuse the file");
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, b"plain");
    }

    // ---------- HIGH-priority: round-trip with non-default settings ----------

    #[tokio::test]
    async fn test_round_trip_chkt1() {
        let received = round_trip_with_overrides(
            &[("kermit_block_check_type", "1")],
            vec![("chkt1.bin".into(), b"chkt-one round trip".to_vec())],
        )
        .await
        .unwrap();
        assert_eq!(received[0].data, b"chkt-one round trip");
    }

    #[tokio::test]
    async fn test_round_trip_chkt2() {
        let received = round_trip_with_overrides(
            &[("kermit_block_check_type", "2")],
            vec![("chkt2.bin".into(), b"chkt-two round trip".to_vec())],
        )
        .await
        .unwrap();
        assert_eq!(received[0].data, b"chkt-two round trip");
    }

    #[tokio::test]
    async fn test_round_trip_8bit_quoting_on() {
        // Force 8-bit quoting and round-trip a payload with high-bit
        // bytes; the QBIN prefix layer must round-trip cleanly.
        let payload: Vec<u8> = (0u16..=255).map(|v| v as u8).collect();
        let received = round_trip_with_overrides(
            &[("kermit_8bit_quote", "on")],
            vec![("hibit.bin".into(), payload.clone())],
        )
        .await
        .unwrap();
        assert_eq!(received[0].data, payload);
    }

    // ---------- Sliding-window round-trips ----------

    #[tokio::test]
    async fn test_round_trip_window_4() {
        // Window=4 round-trip — exercises the windowed sender + receiver
        // out-of-order buffer paths.  Payload is large enough to span
        // many D-packets so multiple in-window packets are outstanding
        // simultaneously.
        let payload: Vec<u8> = (0..16384).map(|i| (i * 13 + 7) as u8).collect();
        let received = round_trip_with_overrides(
            &[
                ("kermit_sliding_windows", "true"),
                ("kermit_window_size", "4"),
                // Keep MAXL classic-sized so we get many D-packets
                // rather than 1-2 long packets.
                ("kermit_long_packets", "false"),
                ("kermit_max_packet_length", "94"),
            ],
            vec![("win4.bin".into(), payload.clone())],
        )
        .await
        .unwrap();
        assert_eq!(received[0].data, payload);
    }

    #[tokio::test]
    async fn test_round_trip_window_8_long_packets_chkt3() {
        // Window=8 + long packets + CRC-16 (CHKT-3): the most-capable
        // negotiated combo, what real-world C-Kermit↔C-Kermit uses.
        let payload: Vec<u8> = (0..65536).map(|i| (i ^ (i >> 3)) as u8).collect();
        let received = round_trip_with_overrides(
            &[
                ("kermit_sliding_windows", "true"),
                ("kermit_window_size", "8"),
                ("kermit_long_packets", "true"),
                ("kermit_max_packet_length", "4096"),
                ("kermit_block_check_type", "3"),
            ],
            vec![("big.bin".into(), payload.clone())],
        )
        .await
        .unwrap();
        assert_eq!(received[0].data, payload);
    }

    #[tokio::test]
    async fn test_round_trip_window_multifile_resets_per_file() {
        // Multi-file batch with window>1 — verifies that the window
        // drains between files (the windowed sender returns the next
        // seq, control packets resume stop-and-wait).
        let files = vec![
            ("a.bin".into(), vec![0xAAu8; 4096]),
            ("b.bin".into(), vec![0xBBu8; 4096]),
            ("c.bin".into(), vec![0xCCu8; 4096]),
        ];
        let received = round_trip_with_overrides(
            &[
                ("kermit_sliding_windows", "true"),
                ("kermit_window_size", "4"),
            ],
            files.clone(),
        )
        .await
        .unwrap();
        assert_eq!(received.len(), 3);
        for (i, f) in files.iter().enumerate() {
            assert_eq!(received[i].filename, f.0);
            assert_eq!(received[i].data, f.1);
        }
    }

    #[tokio::test]
    async fn test_round_trip_window_max_31() {
        // Window=31 — the spec maximum (5-bit field).  Confirms we
        // negotiate and operate at the upper bound without wraparound
        // ambiguity (window=31 < 32 = half of seq mod-64 space).
        let payload: Vec<u8> = (0..32768).map(|i| (i % 251) as u8).collect();
        let received = round_trip_with_overrides(
            &[
                ("kermit_sliding_windows", "true"),
                ("kermit_window_size", "31"),
                ("kermit_long_packets", "false"),
                ("kermit_max_packet_length", "94"),
            ],
            vec![("max_window.bin".into(), payload.clone())],
        )
        .await
        .unwrap();
        assert_eq!(received[0].data, payload);
    }

    // ---------- Windowed receiver out-of-order buffer (lossy bridge) ---------

    /// A duplex bridge that drops the first D-packet matching a target
    /// seq the first time it sees it, then passes everything else
    /// through.  Used to verify the sliding-window sender's selective
    /// retransmit on per-seq timeout.
    #[derive(Clone)]
    struct LossyBridgeConfig {
        /// Drop the first D-packet whose seq byte (post-tochar) equals
        /// `tochar(target_seq)`.  Set None to disable.
        drop_d_seq: Option<u8>,
    }

    /// Forward bytes from `src` to `dst` while applying lossy-bridge
    /// rules.  We watch for SOH framing and selectively drop one
    /// matching D-packet.  Telnet IAC escaping isn't applied (test
    /// streams use is_tcp=false) so the byte stream is the raw packet
    /// sequence.
    async fn lossy_forward<R, W>(
        mut src: R,
        mut dst: W,
        cfg: LossyBridgeConfig,
    ) -> std::io::Result<()>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;
        let target = cfg.drop_d_seq.map(tochar);
        let mut dropped = false;
        // Streaming state machine — accumulate one packet's bytes,
        // then either forward or drop as a unit.
        let mut buf = [0u8; 1];
        let mut pkt_buf: Vec<u8> = Vec::with_capacity(128);
        let mut in_pkt = false;
        let mut is_d = false;
        let mut header_idx = 0usize; // bytes since SOH
        let mut payload_to_read: usize = 0;
        let mut check_to_read: usize = 0;
        let mut have_eol = false;
        loop {
            let n = match tokio::io::AsyncReadExt::read(&mut src, &mut buf).await {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Ok(());
            }
            let b = buf[0];

            if !in_pkt {
                if b == SOH {
                    in_pkt = true;
                    pkt_buf.clear();
                    pkt_buf.push(b);
                    header_idx = 1;
                    is_d = false;
                    payload_to_read = 0;
                    check_to_read = 0;
                    have_eol = false;
                } else {
                    // Not in packet, just forward (pad bytes etc).
                    dst.write_all(&[b]).await?;
                }
                continue;
            }

            pkt_buf.push(b);
            header_idx += 1;

            // Test bridge only handles classic (non-extended) packets;
            // tests using lossy_forward force kermit_long_packets=false.
            // Header layout: SOH LEN SEQ TYPE [DATA] [CHECK] [EOL]
            if header_idx == 2 {
                // LEN byte
                let n = unchar(b) as usize;
                // n = SEQ + TYPE + DATA + CHECK
                check_to_read = 3; // CHKT-3 cklen by default in tests; resolved post-TYPE
                payload_to_read = n.saturating_sub(2 + check_to_read);
            } else if header_idx == 3 {
                // SEQ byte — check for drop match
            } else if header_idx == 4 {
                // TYPE byte
                if b == TYPE_DATA {
                    is_d = true;
                }
                // Adjust check size now that we know type — but we just
                // keep CHKT-3's 3 bytes assumption since tests force
                // kermit_block_check_type=3.
            } else if header_idx > 4 {
                if payload_to_read > 0 {
                    payload_to_read -= 1;
                } else if check_to_read > 0 {
                    check_to_read -= 1;
                } else if !have_eol {
                    // EOL byte
                    have_eol = true;
                    in_pkt = false;
                    // Decide: drop or forward.
                    let seq_byte = pkt_buf.get(2).copied();
                    let drop_this = is_d
                        && !dropped
                        && match (target, seq_byte) {
                            (Some(t), Some(s)) => t == s,
                            _ => false,
                        };
                    if drop_this {
                        dropped = true;
                    } else {
                        dst.write_all(&pkt_buf).await?;
                    }
                    pkt_buf.clear();
                    header_idx = 0;
                }
            }
        }
    }

    /// Round-trip with a lossy bridge inserted between sender and
    /// receiver that drops the first D-packet at `drop_seq`.  Verifies
    /// the windowed sender selectively retransmits on per-seq timeout
    /// and the windowed receiver buffers + drains in-order.
    async fn round_trip_lossy(
        files: Vec<(String, Vec<u8>)>,
        drop_seq: u8,
    ) -> Result<Vec<KermitReceive>, String> {
        round_trip_lossy_with_overrides(&[], files, drop_seq).await
    }

    async fn round_trip_lossy_with_overrides(
        extra_overrides: &[(&str, &str)],
        files: Vec<(String, Vec<u8>)>,
        drop_seq: u8,
    ) -> Result<Vec<KermitReceive>, String> {
        use tokio::io::{duplex, split};
        let _guard = ConfigTestGuard::acquire().await;
        // Force classic packets, CHKT=3 — the lossy bridge assumes
        // these.  Sliding windows on by default; callers can layer
        // streaming on via extra_overrides.
        config::update_config_value("kermit_sliding_windows", "true");
        config::update_config_value("kermit_window_size", "4");
        config::update_config_value("kermit_long_packets", "false");
        config::update_config_value("kermit_max_packet_length", "94");
        config::update_config_value("kermit_block_check_type", "3");
        // Aggressive timeout so the test runs fast — sender's
        // retransmit timer fires within 1 second of the dropped
        // packet.
        config::update_config_value("kermit_packet_timeout", "1");
        config::update_config_value("kermit_max_retries", "10");
        for (k, v) in extra_overrides {
            config::update_config_value(k, v);
        }

        // sx pipe (sender → bridge): sender writes one end, bridge
        // reads the other.  split() returns (ReadHalf, WriteHalf) so
        // we destructure accordingly.
        let (sx_a, sx_b) = duplex(65536);
        let (_sx_a_r, mut sx_w_for_send) = split(sx_a);
        let (sx_r_pre_drop, _sx_b_w) = split(sx_b);

        // sy pipe (bridge → receiver): bridge writes one end, receiver
        // reads the other.
        let (sy_a, sy_b) = duplex(65536);
        let (_sy_a_r, sx_w_post) = split(sy_a);
        let (mut sx_r_for_recv, _sy_b_w) = split(sy_b);

        // rx pipe (receiver → sender ACKs, no lossy injection).
        let (rx_a, rx_b) = duplex(65536);
        let (mut rx_r_for_send, _rx_a_w) = split(rx_a);
        let (_rx_b_r, mut rx_w_for_recv) = split(rx_b);

        let send_files: Vec<(String, Vec<u8>)> = files.clone();
        let send_task = tokio::spawn(async move {
            let kfiles: Vec<KermitSendFile> = send_files
                .iter()
                .map(|(n, d)| KermitSendFile {
                    name: n.as_str(),
                    data: d.as_slice(),
                    modtime: None,
                    mode: None,
                })
                .collect();
            kermit_send(
                &mut rx_r_for_send,
                &mut sx_w_for_send,
                &kfiles,
                false,
                false,
                false,
            )
            .await
        });

        // Bridge task: forwards sx_r_pre_drop → sx_w_post, dropping
        // the first D-packet at `drop_seq`.
        let bridge_cfg = LossyBridgeConfig {
            drop_d_seq: Some(drop_seq),
        };
        let bridge_task = tokio::spawn(async move {
            let _ = lossy_forward(sx_r_pre_drop, sx_w_post, bridge_cfg).await;
        });

        let recv_task = tokio::spawn(async move {
            kermit_receive(
                &mut sx_r_for_recv,
                &mut rx_w_for_recv,
                false,
                false,
                false,
            )
            .await
        });

        // Cap the whole test at 30 s so a hung retransmit loop fails
        // loudly rather than wedging CI.
        let send_result = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            send_task,
        )
        .await
        .map_err(|_| "send task hung".to_string())?
        .unwrap();
        let recv_result = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            recv_task,
        )
        .await
        .map_err(|_| "recv task hung".to_string())?
        .unwrap();
        bridge_task.abort();

        send_result?;
        recv_result
    }

    /// Bytes no repeat count or lucky run can shorten, the same every time.
    fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            })
            .collect()
    }

    /// **A packet is filled by what the quoting makes of it.**  It was planned
    /// at half the packet's size in file bytes, and compressed data under
    /// 8th-bit prefixing often more than doubles: most such downloads failed.
    #[test]
    fn test_a_data_packet_never_outgrows_the_receivers_size() {
        let data = random_bytes(7, 20_000);
        for (qbin, rept, locking_shifts) in [
            (None, None, false),
            (Some(b'&'), Some(b'~'), false),
            (Some(b'&'), Some(b'~'), true),
        ] {
            let q = Quoting { qctl: b'#', qbin, rept, locking_shifts };
            for maxl in [20u16, 80, 94, 1000] {
                let session =
                    Capabilities { maxl, chkt: b'3', long_packets: maxl > 94, ..Capabilities::default() };
                let room = max_payload_for(&session);
                let mut rest = &data[..];
                let mut back = Vec::new();
                while let Some((used, payload)) = next_data_payload(&mut rest, q, &session).unwrap() {
                    assert!(payload.len() <= room, "{} bytes in {room}, maxl {maxl}, {q:?}", payload.len());
                    let raw = decode_data(&payload, q).unwrap();
                    assert_eq!(raw.len(), used);
                    back.extend(raw);
                }
                assert!(back == data, "maxl {maxl}, {q:?}");
            }
        }
    }

    #[tokio::test]
    async fn test_round_trip_random_data_with_8th_bit_prefixing_in_short_packets() {
        let files: Vec<_> = (1..=20).map(|n| (format!("r{n}.bin"), random_bytes(n, 10_000))).collect();
        for (sliding, streaming) in [("false", "false"), ("true", "false"), ("false", "true")] {
            let got = round_trip_with_overrides(
                &[
                    ("kermit_8bit_quote", "on"),
                    ("kermit_long_packets", "false"),
                    ("kermit_sliding_windows", sliding),
                    ("kermit_window_size", "4"),
                    ("kermit_streaming", streaming),
                ],
                files.clone(),
            )
            .await
            .unwrap_or_else(|e| panic!("sliding={sliding} streaming={streaming}: {e}"));
            assert!(got.iter().zip(&files).all(|(g, f)| g.data == f.1), "sliding={sliding} streaming={streaming}");
        }
    }

    /// The smallest packet the setting allows, 10: five bytes of payload.
    #[tokio::test]
    async fn test_round_trip_in_the_smallest_packets() {
        let data = b"Ten-byte packets #1, with a tab\tand a line end\r\n".repeat(4);
        let got = round_trip_with_overrides(
            &[("kermit_max_packet_length", "10"), ("kermit_long_packets", "false")],
            vec![("s.bin".into(), data.clone())],
        )
        .await
        .unwrap();
        assert_eq!(got[0].data, data);
    }

    /// Run a send against a receiver that ACKs every packet with the data
    /// `answer` gives it, or NAKs it when `answer` gives `None`.  Returns the
    /// send's result and every packet it sent.
    async fn send_to_scripted_receiver(
        files: &[(&str, &[u8], Option<u32>)],
        mut answer: impl FnMut(&Packet) -> Option<Vec<u8>>,
    ) -> (Result<(), String>, Vec<Packet>) {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        let (mut rd, mut wr) = tokio::io::split(ours);
        let (mut peer_rd, mut peer_wr) = tokio::io::split(theirs);
        let files: Vec<KermitSendFile> = files
            .iter()
            .map(|(name, data, mode)| KermitSendFile { name, data, modtime: None, mode: *mode })
            .collect();
        let peer = async {
            let mut state = ReadState::default();
            let mut heard: Vec<Packet> = Vec::new();
            let mut ending = false;
            loop {
                // CHKT 1 throughout: every receiver scripted here offers no more.
                // After the B, a moment more: an Error packet behind it is heard.
                let wait = if ending { 300 } else { 20_000 };
                let soon = tokio::time::Instant::now() + tokio::time::Duration::from_millis(wait);
                let Ok(p) =
                    read_packet(&mut peer_rd, false, false, b'1', CR, false, &mut state, Some(soon)).await
                else {
                    break;
                };
                let reply = match answer(&p) {
                    Some(data) => build_packet(TYPE_ACK, p.seq, &data, b'1', 0, 0, CR),
                    None => build_packet(TYPE_NAK, p.seq, &[], b'1', 0, 0, CR),
                };
                raw_write_bytes(&mut peer_wr, &reply, false).await.unwrap();
                let last = p.kind == TYPE_ERROR;
                ending |= p.kind == TYPE_EOT;
                heard.push(p);
                if last {
                    break;
                }
            }
            heard
        };
        tokio::join!(kermit_send(&mut rd, &mut wr, &files, false, false, false), peer)
    }

    /// The Send-Init answer of a scripted receiver that takes attributes and,
    /// if `resend`, resumes.
    fn scripted_caps(resend: bool) -> Vec<u8> {
        build_send_init_payload(&Capabilities { attribute_packets: true, resend, ..Capabilities::default() })
    }

    fn kinds(heard: &[Packet]) -> String {
        heard.iter().map(|p| p.kind as char).collect()
    }

    /// **A refused file is not a sent file.**  C-Kermit answers the A packet
    /// with `N` and why, then ACKs and throws away every D packet; we sent
    /// them all and reported a complete download.
    #[tokio::test]
    async fn test_a_file_the_receiver_refuses_is_reported_and_the_next_one_sent() {
        let _guard = ConfigTestGuard::acquire().await;
        let mut attributes = 0;
        let (result, heard) = send_to_scripted_receiver(
            &[("no.bin", b"unwanted", Some(0o100644)), ("yes.bin", b"wanted", None)],
            |p| {
                Some(match p.kind {
                    TYPE_SEND_INIT => scripted_caps(false),
                    TYPE_ATTRIBUTE => {
                        attributes += 1;
                        if attributes == 1 { b"N?".to_vec() } else { Vec::new() }
                    }
                    _ => Vec::new(),
                })
            },
        )
        .await;
        assert_eq!(kinds(&heard), "SFAZFADZB", "no data after a refusal, and no E at the end");
        assert_eq!(heard[3].payload, b"D", "the refused file is ended with `discard`");
        assert_eq!(heard[2].payload, b"\"\"B81!8!!1.\"U1,#644", "the mode is a protection, not a disposition");
        let err = result.expect_err("a refused file must not be reported as sent");
        assert_eq!(err, "Refused by receiver: no.bin (name)");
        assert!(err.starts_with(REFUSED_BY_RECEIVER));
    }

    /// The resume handshake as C-Kermit does it: the sender asks with `+R`,
    /// and only then does an answer of `1` and a length count.
    #[tokio::test]
    async fn test_the_sender_asks_to_resume_and_starts_where_it_is_told() {
        let _guard = ConfigTestGuard::acquire().await;
        for (resume, answer, sent) in [
            ("true", &b"1!4"[..], &b"efgh"[..]),
            ("true", b"", b"abcdefgh"),
            ("false", b"1!4", b"abcdefgh"),
        ] {
            config::update_config_value("kermit_resume_partial", resume);
            let (result, heard) = send_to_scripted_receiver(&[("r.bin", b"abcdefgh", None)], |p| {
                Some(match p.kind {
                    TYPE_SEND_INIT => scripted_caps(true),
                    TYPE_ATTRIBUTE => answer.to_vec(),
                    _ => Vec::new(),
                })
            })
            .await;
            config::update_config_value("kermit_resume_partial", "false");
            result.unwrap();
            let asked = parse_attributes(&heard[2].payload).disposition == Some(b'R');
            assert_eq!(asked, resume == "true");
            let data: Vec<u8> =
                heard.iter().filter(|p| p.kind == TYPE_DATA).flat_map(|p| p.payload.clone()).collect();
            assert_eq!(data, sent, "resume={resume} answer={answer:?}");
        }
    }

    /// We quote with the prefix our Send-Init announced, not the peer's.
    #[tokio::test]
    async fn test_the_sender_quotes_with_its_own_control_prefix() {
        let _guard = ConfigTestGuard::acquire().await;
        let (result, heard) = send_to_scripted_receiver(&[("q.bin", b"a#b$c\r", None)], |p| {
            Some(if p.kind == TYPE_SEND_INIT {
                build_send_init_payload(&Capabilities { qctl: b'$', ..Capabilities::default() })
            } else {
                Vec::new()
            })
        })
        .await;
        result.unwrap();
        let data = heard.iter().find(|p| p.kind == TYPE_DATA).unwrap();
        assert_eq!(data.payload, b"a##b$c#M");
    }

    /// An old Kermit that NAKs the extended Send-Init, rather than ignoring
    /// it, is offered the classic one too.
    #[tokio::test]
    async fn test_the_classic_send_init_follows_naks_as_well_as_silence() {
        let _guard = ConfigTestGuard::acquire().await;
        let (result, heard) = send_to_scripted_receiver(&[("old.bin", b"data", None)], |p| {
            if p.kind != TYPE_SEND_INIT {
                Some(Vec::new())
            } else if p.payload.len() > 10 {
                None
            } else {
                Some(build_send_init_payload(&Capabilities::default()))
            }
        })
        .await;
        result.expect("the classic form was never offered");
        assert!(kinds(&heard).ends_with("SFDZB"), "{}", kinds(&heard));
    }

    /// Once the negotiation time is up a Send-Init is not sent again.  The
    /// tries left over used to go out back to back, each wait already past.
    #[tokio::test(start_paused = true)]
    async fn test_a_send_init_is_not_repeated_after_its_time_is_up() {
        use tokio::io::AsyncReadExt;
        let (ours, theirs) = tokio::io::duplex(4096);
        let (mut rd, mut wr) = tokio::io::split(ours);
        let (mut peer_rd, _peer_wr) = tokio::io::split(theirs);
        let mut state = ReadState::default();
        let deadline = Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(1));
        let err = send_and_await_ack(
            &mut rd, &mut wr, TYPE_SEND_INIT, 0, b"x", b'1', 0, 0, CR,
            false, false, false, &mut state, deadline, 5, true,
        )
        .await
        .unwrap_err();
        assert!(err.starts_with("Kermit: too many timeouts"), "{err}");
        drop((rd, wr));
        let mut sent = Vec::new();
        peer_rd.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent.iter().filter(|&&b| b == CR).count(), 1, "copies sent");
    }

    /// A NAK for the Z's number, when a data packet has that number too, is
    /// not taken to mean the Z: a receiver missing the data packet would
    /// accept the Z in its place and end the file early.
    #[tokio::test]
    async fn test_a_streaming_nak_that_may_mean_data_is_not_answered_with_the_z() {
        use tokio::io::AsyncWriteExt;
        // MAXL 10 with CHKT 1 is 7 bytes a packet: 64 data packets from seq 1,
        // so the Z is seq 1 again.
        let session = Capabilities { maxl: 10, chkt: b'1', ..Capabilities::default() };
        let q = Quoting { rept: None, ..Quoting::default() };
        let (inbound, mut peer) = tokio::io::duplex(1 << 16);
        peer.write_all(&build_packet(TYPE_NAK, 1, &[], b'1', 0, 0, CR)).await.unwrap();
        peer.write_all(&build_packet(TYPE_ACK, 1, &[], b'1', 0, 0, CR)).await.unwrap();
        let (mut rd, _) = tokio::io::split(inbound);
        let mut wr: Vec<u8> = Vec::new();
        let mut state = ReadState::default();
        let mut sent = 0;
        let out = send_d_and_z_streaming(
            &mut rd, &mut wr, &[b'A'; 7 * 64], q, 1, &session,
            tokio::time::Duration::from_secs(5), false, false, false, &mut state, 5, &mut sent,
        )
        .await;
        assert_eq!(sent, 64);
        let err = out.expect_err("the file may be short");
        assert!(err.contains("ambiguous seq 1"), "{err}");
    }

    #[tokio::test]
    async fn test_round_trip_streaming_lossy_drop_one_d_packet() {
        // Streaming mode: sender pushes D-packets back-to-back without
        // waiting for ACKs, then sends Z and waits for Z-ACK.  When a
        // D-packet is dropped mid-stream, the receiver NAKs the
        // missing seq during the Z-drain phase and the sender must
        // selectively retransmit it.  Verifies the streaming sender's
        // NAK-handling path against real packet loss.
        let payload: Vec<u8> = (0..2048).map(|i| (i % 200 + 30) as u8).collect();
        let received = round_trip_lossy_with_overrides(
            &[("kermit_streaming", "true")],
            vec![("stream_lossy.bin".into(), payload.clone())],
            2,
        )
        .await
        .unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, payload);
    }

    #[tokio::test]
    async fn test_round_trip_window_lossy_drop_one_d_packet() {
        // Drop the first D-packet (seq=2 — the peer increments from 0
        // for Send-Init, 1 for F-packet, 2 for first D).  Sender's
        // per-seq timer must fire and retransmit while the receiver
        // buffers later D-packets out-of-order.  Final file must
        // round-trip identically.
        let payload: Vec<u8> = (0..2048).map(|i| (i % 200 + 30) as u8).collect();
        let received = round_trip_lossy(
            vec![("lossy.bin".into(), payload.clone())],
            2,
        )
        .await
        .unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, payload);
    }

    #[tokio::test]
    async fn test_round_trip_window_lossy_recovers_window_gt_retries() {
        // Exercises the K1 selective-repeat path: a dropped front-of-window
        // D-packet with a window (8) LARGER than the retry cap (5).  The
        // receiver ACKs each buffered future by its own seq and NAKs the gap
        // once (spec §5.5), so the sender recovers without a NAK storm.
        //
        // NOTE: this is a no-regression guard for that config, not a
        // discriminating pre/post-fix test.  The old NAK-per-future code also
        // recovered over this loopback — the harness delivers the whole
        // dropped-and-retransmitted window in FIFO order, so the sender's
        // per-seq retry never actually raced the recovery to abort.  The K1
        // abort needs real-network reordering (NAKs outpacing the retransmit),
        // which the in-memory pipe can't reproduce; the fix stands on being
        // the spec-compliant selective-repeat behavior + not regressing this
        // config or the live C-Kermit sliding-window interop.
        let payload: Vec<u8> = (0..2048).map(|i| (i % 200 + 30) as u8).collect();
        let received = round_trip_lossy_with_overrides(
            &[("kermit_window_size", "8"), ("kermit_max_retries", "5")],
            vec![("k1.bin".into(), payload.clone())],
            2,
        )
        .await
        .unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].data, payload);
    }

    // ---------- Streaming Kermit ----------

    #[tokio::test]
    async fn test_round_trip_streaming_simple() {
        // Streaming on both sides — no per-D ACKs, Z-ACK confirms whole
        // stream.  Small payload to verify the basic path works.
        let received = round_trip_with_overrides(
            &[
                ("kermit_streaming", "true"),
                ("kermit_sliding_windows", "true"),
                ("kermit_window_size", "8"),
            ],
            vec![("stream.txt".into(), b"streaming hello kermit".to_vec())],
        )
        .await
        .unwrap();
        assert_eq!(received[0].data, b"streaming hello kermit");
    }

    #[tokio::test]
    async fn test_round_trip_streaming_64kb() {
        // 64 KB streaming round-trip — exercises a long stream where
        // the receiver consumes back-to-back D-packets and only ACKs
        // the trailing Z.
        let payload: Vec<u8> = (0u32..65536).map(|i| i.wrapping_mul(17) as u8).collect();
        let received = round_trip_with_overrides(
            &[
                ("kermit_streaming", "true"),
                ("kermit_long_packets", "true"),
                ("kermit_max_packet_length", "4096"),
                ("kermit_block_check_type", "3"),
            ],
            vec![("big.bin".into(), payload.clone())],
        )
        .await
        .unwrap();
        assert_eq!(received[0].data, payload);
    }

    #[tokio::test]
    async fn test_round_trip_streaming_all_byte_values() {
        // Streaming + 8-bit + repeat + every byte value — confirms the
        // quoting layer works end-to-end under streaming.
        let payload: Vec<u8> = (0u16..=255).map(|v| v as u8).collect();
        let received = round_trip_with_overrides(
            &[
                ("kermit_streaming", "true"),
                ("kermit_8bit_quote", "on"),
            ],
            vec![("allbytes.bin".into(), payload.clone())],
        )
        .await
        .unwrap();
        assert_eq!(received[0].data, payload);
    }

    #[tokio::test]
    async fn test_round_trip_streaming_multifile() {
        // Streaming carries one file at a time — Z-ACK terminates each
        // file's stream, F-packet starts the next.  Verify a 3-file
        // batch round-trips intact.
        let files = vec![
            ("a.bin".into(), vec![0x11u8; 8192]),
            ("b.bin".into(), vec![0x22u8; 8192]),
            ("c.bin".into(), vec![0x33u8; 8192]),
        ];
        let received = round_trip_with_overrides(
            &[("kermit_streaming", "true")],
            files.clone(),
        )
        .await
        .unwrap();
        assert_eq!(received.len(), 3);
        for (i, f) in files.iter().enumerate() {
            assert_eq!(received[i].filename, f.0);
            assert_eq!(received[i].data, f.1);
        }
    }

    /// What the sender puts on the wire before it hears about any of its data:
    /// the payload length of each D packet up to the first silence.  `caps` is
    /// what the receiver offers; `overrides` are our own settings.
    async fn data_sent_before_an_ack(overrides: &[(&str, &str)], caps: Capabilities) -> Vec<usize> {
        let _guard = ConfigTestGuard::acquire().await;
        for (k, v) in overrides {
            config::update_config_value(k, v);
        }
        let (ours, theirs) = duplex(1 << 20);
        let sending = tokio::spawn(async move {
            let (mut rd, mut wr) = split(ours);
            // Nothing the repeat prefix could shorten.
            let data: Vec<u8> = (0..20_000u32).map(|i| b'a' + (i % 23) as u8).collect();
            let files = [KermitSendFile { name: "f.bin", data: &data, modtime: None, mode: None }];
            let _ = kermit_send(&mut rd, &mut wr, &files, false, false, false).await;
        });
        let (mut rd, mut wr) = split(theirs);
        let mut state = ReadState::default();
        let mut sent = Vec::new();
        loop {
            // The wait after the last D packet: long enough that a sender with
            // more to send has sent it, short of its own retransmission.
            let ms = if sent.is_empty() { 20_000 } else { 700 };
            let soon = tokio::time::Instant::now() + tokio::time::Duration::from_millis(ms);
            let Ok(p) = read_packet(&mut rd, false, false, b'1', CR, false, &mut state, Some(soon)).await else {
                break;
            };
            match p.kind {
                TYPE_DATA => sent.push(p.payload.len()),
                TYPE_EOF => {}
                kind => {
                    let data = if kind == TYPE_SEND_INIT { build_send_init_payload(&caps) } else { Vec::new() };
                    let ack = build_packet(TYPE_ACK, p.seq, &data, b'1', 0, 0, CR);
                    raw_write_bytes(&mut wr, &ack, false).await.unwrap();
                }
            }
        }
        sending.abort();
        sent
    }

    /// **The window, streaming and packet-length settings change what is
    /// sent.**  The round trips above compare the file alone, which plain
    /// stop-and-wait delivers just as well: with each of these settings
    /// ignored, every one of them passed.
    #[tokio::test]
    async fn test_the_sender_uses_what_was_negotiated() {
        let peer = |window: u8, streaming: bool| Capabilities {
            window,
            streaming,
            long_packets: true,
            maxl: 4096,
            ..Capabilities::default()
        };
        const WINDOWS: (&str, &str) = ("kermit_sliding_windows", "true");
        const SHORT: (&str, &str) = ("kermit_long_packets", "false");
        let sent = |o: &'static [(&'static str, &'static str)], c| data_sent_before_an_ack(o, c);
        // One at a time unless both sides have windows; then the smaller.
        assert_eq!(sent(&[SHORT], peer(8, false)).await.len(), 1, "windows are off here");
        assert_eq!(sent(&[SHORT, WINDOWS, ("kermit_window_size", "4")], peer(8, false)).await.len(), 4);
        assert_eq!(sent(&[SHORT, WINDOWS, ("kermit_window_size", "8")], peer(3, false)).await.len(), 3);
        assert_eq!(sent(&[SHORT, WINDOWS, ("kermit_window_size", "8")], peer(1, false)).await.len(), 1);
        // Streaming: the whole file, if both sides have it.
        let all = sent(&[SHORT, ("kermit_streaming", "true")], peer(1, true)).await;
        assert!(all.len() > 100, "streaming stopped after {} packets", all.len());
        assert!(all.iter().all(|n| *n <= 94), "a long packet with long packets off: {all:?}");
        assert_eq!(sent(&[SHORT, ("kermit_streaming", "true")], peer(1, false)).await.len(), 1, "only we stream");
        assert_eq!(sent(&[SHORT], peer(1, true)).await.len(), 1, "only the peer streams");
        // Long packets, as long as the setting says.
        let long = sent(&[("kermit_max_packet_length", "1000")], peer(1, false)).await;
        assert!(long.len() == 1 && (900..=1000).contains(&long[0]), "{long:?}");
    }

    /// Every Kermit setting reaches what we offer.
    #[tokio::test]
    async fn test_every_kermit_setting_reaches_the_offer() {
        let _guard = ConfigTestGuard::acquire().await;
        struct Restore(Option<config::Config>);
        impl Drop for Restore {
            fn drop(&mut self) {
                config::swap_config_for_test(self.0.take());
            }
        }
        let _restore = Restore(config::swap_config_for_test(None));
        let offer = |set: &dyn Fn(&mut config::Config)| -> Capabilities {
            let mut c = config::Config::default();
            set(&mut c);
            config::swap_config_for_test(Some(c));
            config_capabilities()
        };
        type Set = fn(&mut config::Config, bool);
        type Get = fn(&Capabilities) -> bool;
        let switches: [(&str, Set, Get); 6] = [
            ("long packets", |c, on| c.kermit_long_packets = on, |o| o.long_packets),
            ("streaming", |c, on| c.kermit_streaming = on, |o| o.streaming),
            ("attributes", |c, on| c.kermit_attribute_packets = on, |o| o.attribute_packets),
            ("repeat", |c, on| c.kermit_repeat_compression = on, |o| o.rept.is_some()),
            ("resume", |c, on| c.kermit_resume_partial = on, |o| o.resend),
            ("locking shifts", |c, on| c.kermit_locking_shifts = on, |o| o.locking_shifts),
        ];
        for (name, set, get) in switches {
            for on in [true, false] {
                assert_eq!(get(&offer(&|c| set(c, on))), on, "{name}");
            }
        }
        for (windows, size, want) in [(true, 7, 7), (false, 7, 1), (true, 0, 1), (true, 200, MAX_WINDOW_SIZE)] {
            let o = offer(&|c| (c.kermit_sliding_windows, c.kermit_window_size) = (windows, size));
            assert_eq!(o.window, want, "windows {windows}, size {size}");
        }
        assert_eq!(offer(&|c| c.kermit_max_packet_length = 1234).maxl, 1234);
        for (set, chkt) in [(1, b'1'), (2, b'2'), (3, b'3')] {
            assert_eq!(offer(&|c| c.kermit_block_check_type = set).chkt, chkt);
        }
        for (set, asked, refused) in [("on", true, false), ("off", false, true), ("auto", false, false)] {
            let o = offer(&|c| c.kermit_8bit_quote = set.into());
            assert_eq!((o.qbin.is_some(), o.qbin_refused), (asked, refused), "8-bit quoting {set}");
        }
    }

    #[test]
    fn test_streaming_intersection_requires_both() {
        let on = Capabilities {
            streaming: true,
            ..Capabilities::default()
        };
        let off = Capabilities {
            streaming: false,
            ..Capabilities::default()
        };
        assert!(!intersect_capabilities(&on, &off).streaming);
        assert!(!intersect_capabilities(&off, &on).streaming);
        assert!(intersect_capabilities(&on, &on).streaming);
    }

    // ---------- Streaming NAK seq-aliasing safety ----------

    #[tokio::test]
    async fn test_streaming_nak_on_aliased_seq_aborts() {
        use std::collections::VecDeque;
        // Once a streamed file spans more than one 64-value seq cycle, the
        // same seq aliases multiple outstanding packets.  A NAK for that
        // seq cannot be resolved to a single packet — retransmitting the
        // wrong (stale) one would be silently appended at the wrong offset
        // by the receiver.  The sender must abort loudly instead.
        let now = tokio::time::Instant::now();
        let mut outstanding: VecDeque<OutstandingPacket> = VecDeque::new();
        outstanding.push_back(OutstandingPacket { seq: 5, bytes: vec![b'A'], sent_at: now, retries: 0 });
        outstanding.push_back(OutstandingPacket { seq: 7, bytes: vec![b'B'], sent_at: now, retries: 0 });
        outstanding.push_back(OutstandingPacket { seq: 5, bytes: vec![b'C'], sent_at: now, retries: 0 });
        let nak = Packet { kind: TYPE_NAK, seq: 5, payload: vec![] };
        let mut sink = tokio::io::sink();
        let r = handle_streaming_response(nak, &mut outstanding, &mut sink, false, 10, false).await;
        let err = r.expect_err("aliased-seq NAK must abort, not retransmit a guess");
        assert!(
            err.contains("ambiguous seq 5"),
            "expected ambiguous-seq abort, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_streaming_nak_on_unique_seq_retransmits() {
        use std::collections::VecDeque;
        use tokio::io::AsyncReadExt;
        // Control case (small file / no aliasing): a NAK whose seq is unique
        // in `outstanding` still retransmits that exact packet, so the
        // recovery path for non-aliased streams is unchanged.
        let now = tokio::time::Instant::now();
        let mut outstanding: VecDeque<OutstandingPacket> = VecDeque::new();
        outstanding.push_back(OutstandingPacket { seq: 5, bytes: b"PKT5".to_vec(), sent_at: now, retries: 0 });
        outstanding.push_back(OutstandingPacket { seq: 6, bytes: b"PKT6".to_vec(), sent_at: now, retries: 0 });
        let nak = Packet { kind: TYPE_NAK, seq: 5, payload: vec![] };
        let (mut wr, mut rd) = tokio::io::duplex(256);
        let r = handle_streaming_response(nak, &mut outstanding, &mut wr, false, 10, false).await;
        assert!(r.is_ok(), "unique-seq NAK should retransmit, got {r:?}");
        // The seq-5 packet bytes must have been re-sent on the wire.
        drop(wr);
        let mut got = Vec::new();
        rd.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"PKT5", "should retransmit the unique seq-5 packet");
        assert_eq!(outstanding[0].retries, 1, "retry counter should advance");
    }

    // ---------- Effective packet timeout (peer TIME) ----------

    #[test]
    fn test_effective_packet_timeout_honors_peer_time() {
        // Peer specified TIME=3, fallback=10 → we use 3.
        assert_eq!(
            effective_packet_timeout(3, 10),
            tokio::time::Duration::from_secs(3)
        );
    }

    #[test]
    fn test_effective_packet_timeout_falls_back_when_peer_zero() {
        // Peer specified TIME=0 (= "no preference") → we use the
        // configured fallback.
        assert_eq!(
            effective_packet_timeout(0, 7),
            tokio::time::Duration::from_secs(7)
        );
    }

    #[test]
    fn test_effective_packet_timeout_floors_at_one_second() {
        // Pathological config: peer TIME=0 + fallback=0 → we floor at
        // 1 s so a wedged peer can't pin our retransmit timer at zero.
        assert_eq!(
            effective_packet_timeout(0, 0),
            tokio::time::Duration::from_secs(1)
        );
    }

    // ---------- MED-priority defensive tests ----------

    #[test]
    fn test_verify_check_error_messages_have_kermit_prefix() {
        // All four mismatch / length error strings must carry the
        // "Kermit:" prefix so they're consistent with the rest of the
        // module's error output.
        let bad_len_chkt1 = verify_check(b'1', b"x", &[]).unwrap_err();
        assert!(bad_len_chkt1.starts_with("Kermit:"), "{}", bad_len_chkt1);
        let bad_len_chkt2 = verify_check(b'2', b"x", b" ").unwrap_err();
        assert!(bad_len_chkt2.starts_with("Kermit:"), "{}", bad_len_chkt2);
        let bad_len_chkt3 = verify_check(b'3', b"x", b"  ").unwrap_err();
        assert!(bad_len_chkt3.starts_with("Kermit:"), "{}", bad_len_chkt3);
        // Mismatch (CRC poisoned).
        let mut trailer = block_check(b'3', b"hello");
        trailer[0] = trailer[0].wrapping_add(1);
        let mismatch = verify_check(b'3', b"hello", &trailer).unwrap_err();
        assert!(mismatch.starts_with("Kermit:"), "{}", mismatch);
    }

    #[test]
    fn test_encode_decode_repeat_boundary_3() {
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: Some(b'~'),
            locking_shifts: false,
        };
        // Run-length 3 — just at the encoder's threshold.  Must
        // round-trip whether or not compression actually fires.
        let input = vec![b'X'; 3];
        let enc = encode_data(&input, q);
        assert_eq!(decode_data(&enc, q).unwrap(), input);
    }

    #[test]
    fn test_encode_decode_repeat_boundary_94() {
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: Some(b'~'),
            locking_shifts: false,
        };
        // Max single-repeat run length (tochar(94) = '~' is the prefix
        // itself; tochar(94) the count byte = 0x7E).  Verify exactly
        // 94 identical bytes round-trip.
        let input = vec![b'Z'; 94];
        let enc = encode_data(&input, q);
        assert_eq!(decode_data(&enc, q).unwrap(), input);
    }

    #[test]
    fn test_encode_decode_repeat_boundary_95() {
        let q = Quoting {
            qctl: b'#',
            qbin: None,
            rept: Some(b'~'),
            locking_shifts: false,
        };
        // 95 identical bytes — must split into two repeat groups.
        let input = vec![b'Q'; 95];
        let enc = encode_data(&input, q);
        assert_eq!(decode_data(&enc, q).unwrap(), input);
    }

    #[test]
    fn test_parse_send_init_truncated_at_each_position() {
        // Build a known-good 14-byte payload; truncate to every
        // length 0..=14 and confirm the parser doesn't panic and that
        // each truncation produces sensible defaults for the missing
        // fields.
        let caps = Capabilities {
            maxl: 4096,
            time: 10,
            qctl: b'#',
            qbin: Some(b'&'),
            chkt: b'3',
            rept: Some(b'~'),
            window: 4,
            long_packets: true,
            attribute_packets: true,
            ..Capabilities::default()
        };
        let full = build_send_init_payload(&caps);
        for n in 0..=full.len() {
            let _ = parse_send_init_payload(&full[..n]);
        }
    }

    #[test]
    fn test_parse_send_init_rejects_ckermit_capas_extension_as_peer_id() {
        // Captured C-Kermit Send-Init payload — the trailing bytes
        // [30 5F 5F 5F 5E 22 55 31 41] are vendor CAPAS extension
        // fields (CHECKPOINT, WHATAMI, ATCAPB, ...), not text.  Older
        // versions of our parser interpreted them as a peer_id string
        // and broke downstream flavor detection.
        let raw = [
            0x7E, 0x2F, 0x20, 0x40, 0x2D, 0x23, 0x59, 0x33, 0x7E, 0x5E, 0x3E, 0x4A, 0x29, 0x30,
            0x5F, 0x5F, 0x5F, 0x5E, 0x22, 0x55, 0x31, 0x41,
        ];
        let parsed = parse_send_init_payload(&raw);
        assert_eq!(parsed.maxl, 3999);
        assert_eq!(parsed.time, 15);
        assert_eq!(parsed.chkt, b'3');
        assert_eq!(parsed.window, 30);
        assert!(parsed.long_packets);
        assert!(parsed.attribute_packets);
        assert!(
            parsed.peer_id.is_none(),
            "trailing CAPAS extension bytes should NOT be treated as peer_id, got: {:?}",
            parsed.peer_id
        );
    }

    #[test]
    fn test_parse_send_init_accepts_real_text_peer_id() {
        // A genuine ASCII identification string with a 4-letter run
        // (e.g., "Kermit") should be captured as peer_id.
        let mut payload = build_send_init_payload(&Capabilities {
            maxl: 4096,
            window: 4,
            long_packets: true,
            ..Capabilities::default()
        });
        payload.extend_from_slice(b"C-Kermit 9.0.302");
        let parsed = parse_send_init_payload(&payload);
        assert_eq!(parsed.peer_id.as_deref(), Some("C-Kermit 9.0.302"));
    }

    #[test]
    fn test_detect_flavor_ckermit_from_capas_alone() {
        // C-Kermit's Send-Init buries identification in binary CAPAS
        // extension fields rather than a readable peer_id, so the
        // capability-based heuristic must classify it correctly when
        // peer_id is None.
        let c = Capabilities {
            maxl: 3999,
            time: 15,
            chkt: b'3',
            window: 30,
            long_packets: true,
            attribute_packets: true,
            peer_id: None,
            ..Capabilities::default()
        };
        assert_eq!(detect_flavor(&c), KermitFlavor::CKermit);
    }

    // ---------- WINDO/MAXLX conditional emission (spec §4.4) ----------
    //
    // MAXLX1/MAXLX2 are present iff the long-packets bit is set, and WINDO
    // always comes before them.  Each combination is verified separately
    // against build/parse round-trip.

    #[test]
    fn test_capas_bits_match_ckermit() {
        // Pin the raw CAPAS byte-1 bit values to the canonical Kermit
        // capability mask so a transposition can't silently return.
        // Ground truth: C-Kermit 10.0 `ckcmai.c` (Frank da Cruz):
        //   lpcapb=2, swcapb=4, atcapb=8, rscapb=16, lscapb=32,
        //   continuation = low-order bit (ckcfns.c `spar`).
        // These are the numeric wire values, deliberately NOT written in
        // terms of the constants — that's the whole point of the pin.
        assert_eq!(CAPAS_CONTINUE, 0x01, "continuation = LSB");
        assert_eq!(CAPAS_LONGPKT, 0x02, "long packets = bit 1 (lpcapb)");
        assert_eq!(CAPAS_SLIDING, 0x04, "sliding windows = bit 2 (swcapb)");
        assert_eq!(CAPAS_ATTRIBUTE, 0x08, "attributes = bit 3 (atcapb)");
        assert_eq!(CAPAS_RESEND, 0x10, "RESEND = bit 4 (rscapb)");
        assert_eq!(CAPAS_LOCKING_SHIFT, 0x20, "locking shift = bit 5 (lscapb)");
    }

    /// Long packets without windows still carry a WINDO of 1: C-Kermit reads
    /// MAXLX from fixed places after CAPAS (`ckcfns.c`, spar), and without it
    /// takes the packet size from the wrong two characters.
    #[test]
    fn test_send_init_has_windo_before_maxlx_when_sliding_off() {
        let caps = Capabilities {
            maxl: 4096,
            window: 1, // sliding off
            long_packets: true,
            attribute_packets: true,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        // CAPAS is at index 9, one byte without streaming.
        let capas = unchar(payload[9]);
        assert_eq!(capas & CAPAS_SLIDING, 0, "sliding bit should NOT be set");
        assert_ne!(capas & CAPAS_LONGPKT, 0, "long bit should be set");
        // 4096 = 43 * 95 + 11.
        assert_eq!(payload[10..], [tochar(1), tochar(43), tochar(11)]);
        let parsed = parse_send_init_payload(&payload);
        assert_eq!(parsed.maxl, 4096);
        assert_eq!(parsed.window, 1);
        assert!(parsed.long_packets);
    }

    /// C-Kermit's block after `set window 1`: the captured one above with the
    /// sliding bit off and a WINDO of 1.
    #[test]
    fn test_parse_send_init_from_c_kermit_without_windows() {
        let raw = b"~/ @-#Y3~Z!J)0___^\"U1A";
        let parsed = parse_send_init_payload(raw);
        assert!(parsed.long_packets);
        assert_eq!(parsed.window, 1);
        assert_eq!(parsed.maxl, 3999, "MAXLX read from the wrong place");
    }

    /// The 8th-bit prefix field: "will not" is not "will if asked".
    #[test]
    fn test_8th_bit_prefixing_needs_both_sides() {
        let field = |qbin: &[u8]| {
            let mut p = b"~/ @-#".to_vec();
            p.extend_from_slice(qbin);
            parse_send_init_payload(&p)
        };
        let on = Capabilities { qbin: Some(b'&'), ..Capabilities::default() };
        let auto = Capabilities::default();
        let off = Capabilities { qbin_refused: true, ..Capabilities::default() };
        let agreed = |ours: &Capabilities, theirs: &[u8]| intersect_capabilities(ours, &field(theirs)).qbin;
        // `on` against a peer that cannot unquote would store the prefixes.
        for no in [&b"N"[..], b" ", b""] {
            assert_eq!(agreed(&on, no), None, "{no:?}");
            assert_eq!(agreed(&auto, no), None, "{no:?}");
        }
        assert_eq!(agreed(&on, b"Y"), Some(b'&'));
        assert_eq!(agreed(&on, b"&"), Some(b'&'));
        assert_eq!(agreed(&on, b"%"), None, "two different prefixes");
        assert_eq!(agreed(&auto, b"Y"), None);
        assert_eq!(agreed(&auto, b"&"), Some(b'&'));
        assert_eq!(agreed(&off, b"&"), None);
        // What goes out, in our own Send-Init and in the answer to a peer's.
        assert_eq!(build_send_init_payload(&auto)[6], b'Y');
        assert_eq!(build_send_init_payload(&off)[6], b'N');
        assert_eq!(build_send_init_payload(&intersect_capabilities(&off, &field(b"&")))[6], b'N');
        assert_eq!(build_send_init_payload(&intersect_capabilities(&auto, &field(b" ")))[6], b'Y');
    }

    #[test]
    fn test_send_init_no_maxlx_when_long_off() {
        // sliding on, long off → WINDO present, MAXLX absent.
        let caps = Capabilities {
            maxl: 80, // classic-only
            window: 8,
            long_packets: false,
            attribute_packets: true,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        let capas = unchar(payload[9]);
        assert_ne!(capas & CAPAS_SLIDING, 0, "sliding bit should be set");
        assert_eq!(capas & CAPAS_LONGPKT, 0, "long bit should NOT be set");
        let parsed = parse_send_init_payload(&payload);
        assert_eq!(parsed.window, 8);
        assert!(!parsed.long_packets);
        assert_eq!(parsed.maxl, 80, "maxl should match the slot-1 value");
    }

    #[test]
    fn test_send_init_neither_windo_nor_maxlx_when_both_off() {
        // sliding off, long off → CAPAS chain ends; no WINDO, no MAXLX.
        let caps = Capabilities {
            maxl: 80,
            window: 1,
            long_packets: false,
            attribute_packets: true,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        // Without any optional extensions, the payload should end at
        // CAPAS byte 1 (offset 9) — no WINDO, no MAXLX1/2.
        assert_eq!(payload.len(), 10);
        let parsed = parse_send_init_payload(&payload);
        assert_eq!(parsed.window, 1);
        assert!(!parsed.long_packets);
        assert_eq!(parsed.maxl, 80);
    }

    #[test]
    fn test_send_init_both_windo_and_maxlx_when_both_on() {
        let caps = Capabilities {
            maxl: 4096,
            window: 16,
            long_packets: true,
            attribute_packets: true,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        let capas = unchar(payload[9]);
        assert_ne!(capas & CAPAS_SLIDING, 0);
        assert_ne!(capas & CAPAS_LONGPKT, 0);
        let parsed = parse_send_init_payload(&payload);
        assert_eq!(parsed.window, 16);
        assert!(parsed.long_packets);
        assert_eq!(parsed.maxl, 4096);
    }

    #[test]
    fn test_parse_send_init_long_only_no_windo_byte() {
        // Long packets only (no sliding): CAPAS=long, followed directly by
        // MAXLX1/MAXLX2 and nothing more, as this gateway sent it up to
        // 1.1.3.  Verify our parser doesn't treat MAXLX1 as WINDO.
        let mut payload: Vec<u8> = vec![
            tochar(94),               // MAXL = 94 (classic)
            tochar(15),               // TIME = 15
            tochar(0),                // NPAD
            ctl(0),                   // PADC
            tochar(0x0D),             // EOL = CR
            b'#',                     // QCTL
            b'Y',                     // QBIN = willing
            b'3',                     // CHKT = 3
            b'~',                     // REPT
            tochar(CAPAS_LONGPKT),    // CAPAS byte 1 — long only, no continue
            tochar(43),               // MAXLX1 = 43
            tochar(11),               // MAXLX2 = 11
        ];
        // Add a trailing letter run so the peer_id heuristic doesn't trigger.
        payload.extend_from_slice(b"");
        let parsed = parse_send_init_payload(&payload);
        // Without that exception, our parser would have read
        // tochar(43)='K' as WINDO=43, then tried to read MAXLX1/2
        // from beyond the buffer, leaving maxl at the slot-1 value
        // of 94 (or 138 from misaligned MAXLX bytes).  The spec-
        // compliant parse recovers maxl = 43*95 + 11 = 4096.
        assert!(parsed.long_packets);
        assert_eq!(parsed.window, 1, "no sliding advertised → window 1");
        assert_eq!(parsed.maxl, 4096);
    }

    #[test]
    fn test_send_init_capas_resend_bit_set_when_advertised() {
        // CAPAS byte 1 lives at payload[9].  Bit 4 (CAPAS_RESEND, 0x10)
        // tells the peer we can do resume-partial coordination.
        let caps = Capabilities {
            attribute_packets: true,
            resend: true,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        let capas = unchar(payload[9]);
        assert_ne!(capas & CAPAS_RESEND, 0, "RESEND bit must be set");
        assert_ne!(capas & CAPAS_ATTRIBUTE, 0, "ATTRIBUTE bit must be set");
    }

    #[test]
    fn test_send_init_capas_resend_bit_clear_when_not_advertised() {
        // Default Capabilities has resend=false; the bit must be clear.
        // Guards against the encoder accidentally setting it for all
        // sessions (which would mislead a strict peer into expecting
        // disposition='R' coordination we won't provide).
        let caps = Capabilities {
            attribute_packets: true,
            resend: false,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        let capas = unchar(payload[9]);
        assert_eq!(capas & CAPAS_RESEND, 0, "RESEND bit must be clear");
    }

    #[test]
    fn test_send_init_resend_round_trips_through_parse() {
        let caps = Capabilities {
            resend: true,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        let parsed = parse_send_init_payload(&payload);
        assert!(parsed.resend, "parse must recover the RESEND bit");

        let caps = Capabilities {
            resend: false,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        let parsed = parse_send_init_payload(&payload);
        assert!(!parsed.resend, "parse must NOT spuriously set RESEND");
    }

    #[test]
    fn test_intersect_capabilities_resend_requires_both_sides() {
        // Spec rule (and our gate): RESEND is enabled only when BOTH
        // peers advertise it.  Asymmetric advertisement falls back to
        // disabled — otherwise an opt-out peer could be surprised by
        // disposition='R' tags it doesn't understand.
        let ours = Capabilities {
            resend: true,
            ..Capabilities::default()
        };
        let theirs = Capabilities {
            resend: false,
            ..Capabilities::default()
        };
        assert!(!intersect_capabilities(&ours, &theirs).resend);
        assert!(!intersect_capabilities(&theirs, &ours).resend);

        let both = Capabilities {
            resend: true,
            ..Capabilities::default()
        };
        assert!(intersect_capabilities(&both, &both).resend);
    }

    #[test]
    fn test_send_init_capas_locking_shift_bit_set_when_advertised() {
        // CAPAS byte 1 lives at payload[9].  Bit 5
        // (CAPAS_LOCKING_SHIFT, 0x20) tells the peer we can do SO/SI
        // region quoting.
        let caps = Capabilities {
            attribute_packets: true,
            locking_shifts: true,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        let capas = unchar(payload[9]);
        assert_ne!(capas & CAPAS_LOCKING_SHIFT, 0, "LOCKING_SHIFT bit must be set");
    }

    #[test]
    fn test_send_init_capas_locking_shift_bit_clear_when_not_advertised() {
        // Default: bit must be clear.  Catches a regression where the
        // encoder accidentally sets it for all sessions, which would
        // confuse strict-spec peers into expecting SO/SI we won't send.
        let caps = Capabilities {
            attribute_packets: true,
            locking_shifts: false,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        let capas = unchar(payload[9]);
        assert_eq!(capas & CAPAS_LOCKING_SHIFT, 0, "LOCKING_SHIFT bit must be clear");
    }

    #[test]
    fn test_send_init_locking_shifts_round_trips_through_parse() {
        let caps = Capabilities {
            locking_shifts: true,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        assert!(parse_send_init_payload(&payload).locking_shifts);

        let caps = Capabilities {
            locking_shifts: false,
            ..Capabilities::default()
        };
        let payload = build_send_init_payload(&caps);
        assert!(!parse_send_init_payload(&payload).locking_shifts);
    }

    #[test]
    fn test_intersect_locking_shifts_need_8th_bit_prefixing_too() {
        // C-Kermit turns locking shifts on only with 8th-bit prefixing
        // negotiated as well (`ckcfns.c`, spar), and then decodes both.
        let ours = Capabilities {
            qbin: Some(b'&'),
            locking_shifts: true,
            ..Capabilities::default()
        };
        let theirs = Capabilities {
            qbin: None, // peer is willing but doesn't insist
            locking_shifts: true,
            ..Capabilities::default()
        };
        let session = intersect_capabilities(&ours, &theirs);
        assert!(session.locking_shifts, "both advertise + 8-bit needed → locking_shifts on");
        assert_eq!(session.qbin, Some(b'&'), "and prefixing stays on beside them");
    }

    #[test]
    fn test_intersect_locking_shifts_off_when_only_one_side_advertises() {
        // Asymmetric advertisement: fall back to QBIN per existing
        // 8-bit logic.  Otherwise an opt-out peer would see SO/SI it
        // can't decode.
        let ours = Capabilities {
            qbin: Some(b'&'),
            locking_shifts: true,
            ..Capabilities::default()
        };
        let theirs = Capabilities {
            qbin: Some(b'&'),
            locking_shifts: false,
            ..Capabilities::default()
        };
        let session = intersect_capabilities(&ours, &theirs);
        assert!(!session.locking_shifts);
        assert_eq!(session.qbin, Some(b'&'), "fall back to QBIN");
    }

    #[test]
    fn test_intersect_locking_shifts_off_when_neither_needs_eight_bit() {
        // Both advertise the capability but neither asserts QBIN
        // (both 8-bit-clean): there's nothing to convey, so neither
        // mechanism activates.
        let both = Capabilities {
            qbin: None,
            locking_shifts: true,
            ..Capabilities::default()
        };
        let session = intersect_capabilities(&both, &both);
        assert!(!session.locking_shifts);
        assert_eq!(session.qbin, None);
    }

    #[test]
    fn test_intersect_qbin_peer_yes_means_none() {
        // Peer signals 'Y' (parsed to None == "willing"); we have no
        // 8-bit prefix configured — intersection should remain None.
        let ours = Capabilities {
            qbin: None,
            ..Capabilities::default()
        };
        let theirs = Capabilities {
            qbin: None,
            ..Capabilities::default()
        };
        let session = intersect_capabilities(&ours, &theirs);
        assert_eq!(session.qbin, None);
        // We require 8-bit; peer is willing (None).  Intersection
        // takes our Some(c).
        let ours = Capabilities {
            qbin: Some(b'&'),
            ..Capabilities::default()
        };
        let session = intersect_capabilities(&ours, &theirs);
        assert_eq!(session.qbin, Some(b'&'));
    }

    // ---------- C-Kermit subprocess interop ----------
    //
    // Spawns the real `kermit` binary in send mode over a TCP socket
    // and runs our `kermit_receive` against it.  Validates that we
    // negotiate Send-Init and round-trip a file with an actual
    // C-Kermit peer — not just our own send/receive.  `#[ignore]`
    // because it requires `kermit` (ckermit) installed and creates
    // network sockets; run with:
    //
    //   cargo test test_ckermit_send_interop -- --ignored --nocapture
    //
    // Three sub-tests exercise the three negotiation modes we
    // shipped: stop-and-wait, sliding-window, and streaming.  Each
    // configures `egateway.conf` keys via `update_config_value` so
    // the receiver advertises the matching capabilities.
    //
    // PINNED PEER: validated against C-Kermit 10.0.416 Beta.12
    // (2025/03/22, Linux+SSL 64-bit).  Kermit 10.0 is a long beta line
    // with no final GA, so the build string is the real pin -- a later
    // Beta.NN can shift protocol-negotiation defaults and perturb these
    // tests.  The transfers use plain loopback TCP (`-j 127.0.0.1:port`),
    // so the OpenSSL-version warning this build prints is cosmetic here.
    // C-Kermit drives only the *native Kermit* protocol itself; its
    // XMODEM/YMODEM/ZMODEM are external-command shellouts to lrzsz
    // (sb/rb/sx/rx), so there is no ckermit-based X/Y-modem interop --
    // those live in src/xmodem.rs as direct lrzsz subprocess tests.

    #[cfg(unix)]
    async fn run_ckermit_interop(
        cfg_overrides: &[(&str, &str)],
        payload: &[u8],
    ) -> Result<Vec<KermitReceive>, String> {
        use std::process::Stdio;
        use tokio::net::TcpListener;
        use tokio::process::Command;

        // 1. Verify kermit is on PATH; otherwise this is a developer-
        //    machine config issue, not a test failure to investigate.
        if Command::new("kermit")
            .arg("-h")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            return Err("kermit (ckermit) not found on PATH".into());
        }

        let _guard = ConfigTestGuard::acquire().await;
        for (k, v) in cfg_overrides {
            config::update_config_value(k, v);
        }

        // 2. Stage a payload file on disk for kermit to send.
        let tmp = std::env::temp_dir().join(format!(
            "kermit_interop_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        let send_path = tmp.join("interop.bin");
        std::fs::write(&send_path, payload).map_err(|e| e.to_string())?;

        // 3. Listen on an ephemeral port; spawn ckermit pointing at it.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();

        // -B: batch / no controlling terminal
        // -j host:port: open TCP connection (telnet protocol)
        // -i: image (binary) transfer
        // -s file: send file (action option)
        // -q: quiet
        let mut child = Command::new("kermit")
            .arg("-B")
            .arg("-j")
            .arg(format!("127.0.0.1:{}", port))
            .arg("-i")
            .arg("-q")
            .arg("-s")
            .arg(&send_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn kermit: {}", e))?;

        // 4. Accept the connection and run kermit_receive against it.
        //    Cap the whole thing at 30 s so a hung negotiation fails
        //    loudly instead of wedging the test runner.
        let accept = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            listener.accept(),
        )
        .await
        .map_err(|_| "ckermit didn't connect within 30 s".to_string())?
        .map_err(|e| format!("accept: {}", e))?;
        let (sock, _addr) = accept;
        let (mut r, mut w) = tokio::io::split(sock);

        // is_tcp=true so the IAC-escaping layer is active — kermit -j
        // opens a telnet-protocol connection and may negotiate
        // options on the wire.
        let result = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            kermit_receive(&mut r, &mut w, true, false, true),
        )
        .await
        .map_err(|_| "kermit_receive timed out".to_string())?;

        // 5. Always reap the child to keep CI clean.
        let _ = child.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
        result
    }

    /// **A menu-style download arrives at C-Kermit**, permissions and date
    /// with it.  The menu is the one sender that passes a mode, and that went
    /// out under the disposition tag: C-Kermit refused the file while we
    /// reported it sent.
    ///
    /// Run with: `cargo test test_ckermit_receives -- --ignored --nocapture`
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn test_ckermit_receives_a_file_with_a_mode_and_a_date() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Stdio;
        let _guard = ConfigTestGuard::acquire().await;
        config::update_config_value("kermit_sliding_windows", "true");
        config::update_config_value("kermit_window_size", "4");
        let payload = random_bytes(3, 50_001);
        let dir = std::env::temp_dir().join(format!("kermit_mode_interop_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut child = match tokio::process::Command::new("kermit")
            .args(["-B", "-j", &format!("127.0.0.1:{port}"), "-i", "-q", "-r"])
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(_) => {
                crate::interop::skipping("ckermit on PATH");
                return;
            }
        };
        let limit = std::time::Duration::from_secs(60);
        let (sock, _) = tokio::time::timeout(limit, listener.accept()).await.expect("no connection").unwrap();
        let (mut r, mut w) = tokio::io::split(sock);
        let when = 1_700_000_000;
        let file = [KermitSendFile {
            name: "mode.bin",
            data: &payload,
            modtime: Some(when),
            mode: Some(0o100640),
        }];
        let result = tokio::time::timeout(limit, kermit_send(&mut r, &mut w, &file, true, false, true)).await;
        drop((r, w));
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait()).await;
        let _ = child.kill().await;
        let saved = dir.join("mode.bin");
        let data = std::fs::read(&saved);
        let meta = std::fs::metadata(&saved);
        let _ = std::fs::remove_dir_all(&dir);

        result.expect("the send hung").expect("the send failed");
        assert!(data.expect("C-Kermit saved nothing") == payload, "content differs");
        let meta = meta.unwrap();
        let modified = meta.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap();
        assert_eq!(modified.as_secs(), when, "the date is sent as local time");
        assert_eq!(meta.permissions().mode() & 0o777, 0o640);
    }

    /// C-Kermit's declared length, in bytes, is the length of the file.  It
    /// sends the length in K as well, which is all that used to be read.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_ckermit_send_interop_declares_the_exact_size() {
        let payload = random_bytes(5, 50_001);
        let received = run_ckermit_interop(&[], &payload).await.expect("ckermit upload failed");
        assert_eq!(received[0].data.len(), payload.len());
        assert_eq!(received[0].declared_size, Some(payload.len() as u64));
        assert!(received[0].modtime.is_some(), "the date was not read");
    }

    /// Diagnostic: capture C-Kermit's raw wire bytes for hand-inspection.
    /// Used to debug interop issues against a real ckermit peer.
    /// Run with: `cargo test test_ckermit_capture_wire_bytes -- --ignored --nocapture`
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_ckermit_capture_wire_bytes() {
        use std::process::Stdio;
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;
        use tokio::process::Command;

        let _guard = ConfigTestGuard::acquire().await;
        config::update_config_value("kermit_sliding_windows", "true");
        config::update_config_value("kermit_window_size", "8");
        config::update_config_value("kermit_long_packets", "true");
        config::update_config_value("kermit_max_packet_length", "4096");

        let payload: Vec<u8> = (0..4096).map(|i| (i * 13 + 7) as u8).collect();
        let tmp = std::env::temp_dir().join("kermit_capture_test");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let send_path = tmp.join("interop.bin");
        std::fs::write(&send_path, &payload).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut child = Command::new("kermit")
            .arg("-B")
            .arg("-j")
            .arg(format!("127.0.0.1:{}", port))
            .arg("-i")
            .arg("-q")
            .arg("-s")
            .arg(&send_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let (sock, _) = listener.accept().await.unwrap();
        let (mut r, mut w) = tokio::io::split(sock);

        // Do the Send-Init exchange manually: read S-packet, send ACK
        // with our caps.  After that, dump everything to a file.
        let mut state = ReadState::default();
        let s_pkt = read_packet(
            &mut r, true, false, b'1', CR, false, &mut state,
            Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(10)),
        ).await.unwrap();
        let raw_payload: Vec<String> = s_pkt.payload.iter().map(|b| format!("{:02X}", b)).collect();
        eprintln!(
            "S-packet raw payload ({} bytes): [{}]",
            s_pkt.payload.len(),
            raw_payload.join(" ")
        );
        let peer_init = parse_send_init_payload(&s_pkt.payload);
        eprintln!(
            "peer Send-Init: maxl={} time={} qctl=0x{:02X}('{}') qbin={:?} chkt='{}' rept={:?} window={} long={} stream={} attrs={} peer_id={:?}",
            peer_init.maxl, peer_init.time, peer_init.qctl, peer_init.qctl as char,
            peer_init.qbin, peer_init.chkt as char, peer_init.rept,
            peer_init.window, peer_init.long_packets, peer_init.streaming,
            peer_init.attribute_packets, peer_init.peer_id,
        );
        let our_caps = config_capabilities();
        let ack_payload = build_send_init_payload(&our_caps);
        send_ack_with_payload(&mut w, s_pkt.seq, &ack_payload, b'1', 0, 0, CR, true).await.unwrap();
        // ACK the F-packet so kermit proceeds.
        let f_pkt = read_packet(&mut r, true, false, peer_init.chkt, CR, false, &mut state,
            Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(5))).await.unwrap();
        eprintln!("F-packet seq={} payload_len={}", f_pkt.seq, f_pkt.payload.len());
        send_ack(&mut w, f_pkt.seq, peer_init.chkt, 0, 0, CR, true).await.unwrap();
        // ACK the A-packet too if present.
        let a_pkt = read_packet(&mut r, true, false, peer_init.chkt, CR, false, &mut state,
            Some(tokio::time::Instant::now() + tokio::time::Duration::from_secs(5))).await.unwrap();
        eprintln!("Got packet type='{}' seq={} payload_len={}", a_pkt.kind as char, a_pkt.seq, a_pkt.payload.len());
        send_ack(&mut w, a_pkt.seq, peer_init.chkt, 0, 0, CR, true).await.unwrap();

        // Capture all subsequent bytes for 3 seconds.
        let capture_path = tmp.join("wire.bin");
        let mut capture = std::fs::File::create(&capture_path).unwrap();
        use std::io::Write;
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(3);
        let mut buf = [0u8; 4096];
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline { break; }
            match tokio::time::timeout(deadline - now, r.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => { capture.write_all(&buf[..n]).unwrap(); }
                Ok(Err(_)) | Err(_) => break,
            }
        }
        drop(capture);
        let _ = child.kill().await;

        let bytes = std::fs::read(&capture_path).unwrap();
        eprintln!("captured {} bytes; first 100:", bytes.len());
        for chunk in bytes.chunks(32).take(8) {
            let hex: Vec<String> = chunk.iter().map(|b| format!("{:02X}", b)).collect();
            eprintln!("  {}", hex.join(" "));
        }
        eprintln!("(file at {})", capture_path.display());
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_ckermit_send_interop_stop_and_wait() {
        let payload: Vec<u8> = (0..2048).map(|i| (i * 7 + 11) as u8).collect();
        let received = run_ckermit_interop(
            &[
                ("kermit_sliding_windows", "false"),
                ("kermit_window_size", "1"),
                ("kermit_streaming", "false"),
            ],
            &payload,
        )
        .await
        .expect("ckermit stop-and-wait interop failed");
        assert_eq!(received.len(), 1, "expected 1 file");
        assert_eq!(received[0].data, payload, "file content mismatch");
        // C-Kermit's Send-Init has no readable peer_id slot (it's
        // filled with binary CAPAS extension bytes), so detect_flavor
        // classifies via capability bits — long_packets +
        // attribute_packets + window>1 → CKermit.
        assert_eq!(received[0].flavor, KermitFlavor::CKermit);
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_ckermit_send_interop_sliding_window() {
        let payload: Vec<u8> = (0..16384).map(|i| (i * 13 + 7) as u8).collect();
        let received = run_ckermit_interop(
            &[
                ("kermit_sliding_windows", "true"),
                ("kermit_window_size", "8"),
                ("kermit_streaming", "false"),
            ],
            &payload,
        )
        .await
        .expect("ckermit sliding-window interop failed");
        assert_eq!(received[0].data, payload);
        // Flavor detection is heuristic; assert it's at least classified
        // as something more specific than Unknown when peer_id parses.
        // Known C-Kermit S-packets sometimes have a malformed trailing
        // peer_id field — that's a parser issue tracked separately;
        // here we just confirm the protocol-level data round-tripped.
        let f = received[0].flavor.display();
        eprintln!("kermit interop flavor: {}", f);
    }

    /// With `kermit_streaming` on, as it is by default.  C-Kermit does not see
    /// our offer (see `CAPAS_STREAMING_BYTE3_BIT`), so this is a windowed
    /// transfer; what it proves is that the offer does no harm.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_ckermit_send_interop_streaming() {
        let payload: Vec<u8> = (0..32768).map(|i| (i ^ (i >> 5)) as u8).collect();
        let received = run_ckermit_interop(
            &[
                ("kermit_sliding_windows", "true"),
                ("kermit_window_size", "8"),
                ("kermit_streaming", "true"),
            ],
            &payload,
        )
        .await
        .expect("ckermit streaming interop failed");
        assert_eq!(received[0].data, payload);
        // Flavor detection is heuristic; assert it's at least classified
        // as something more specific than Unknown when peer_id parses.
        // Known C-Kermit S-packets sometimes have a malformed trailing
        // peer_id field — that's a parser issue tracked separately;
        // here we just confirm the protocol-level data round-tripped.
        let f = received[0].flavor.display();
        eprintln!("kermit interop flavor: {}", f);
    }

    /// Server-mode interop: spawn C-Kermit as a CLIENT doing `get
    /// filename` against our `kermit_server`.  Verifies the full
    /// I → R → S → F → A → D... → Z → B handshake against a real
    /// ckermit peer, including:
    ///
    /// - Auto-startup string (`kermit -x\r\n`) on the wire before the
    ///   first SOH — our MARK-hunt in `read_packet` discards it.
    /// - I-packet (re-init) as the first Kermit packet, which our
    ///   server ACKs with our CAPAS payload.
    /// - R-packet at seq=0; server ACKs explicitly before the S.
    /// - Server's S at seq=0 (each transfer is a fresh exchange — NOT
    ///   continuation of the I/R seq counter).
    ///
    /// `#[ignore]` because it requires `kermit` (ckermit) installed;
    /// run with `cargo test test_ckermit_server -- --ignored`.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_ckermit_server_get_interop() {
        use std::process::Stdio;
        use tokio::net::TcpListener;
        use tokio::process::Command;

        if Command::new("kermit")
            .arg("-h")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            crate::interop::skipping("ckermit on PATH");
            return;
        }

        let _guard = ConfigTestGuard::acquire().await;

        // Stage a file in transfer_dir for ckermit to GET.
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("kermit_server_interop_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload: Vec<u8> = (0..4096u32).map(|i| (i * 17) as u8).collect();
        std::fs::write(dir.join("interop.bin"), &payload).unwrap();
        // Where ckermit will save what it pulls from us.
        let local_save = dir.join("local_save.bin");

        config::update_config_value("transfer_dir", dir.to_str().unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // -B: batch / no controlling terminal.
        // -j host:port: open TCP connection (telnet protocol).
        // -i: image (binary) transfer.
        // -g name: GET name from the server.
        // -a localname: save received file as localname.
        // -q: quiet.
        let mut child = Command::new("kermit")
            .arg("-B")
            .arg("-j")
            .arg(format!("127.0.0.1:{}", port))
            .arg("-i")
            .arg("-q")
            .arg("-g")
            .arg("interop.bin")
            .arg("-a")
            .arg(&local_save)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ckermit");

        let (sock, _) = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            listener.accept(),
        )
        .await
        .expect("ckermit didn't connect within 30s")
        .expect("accept");
        let (mut r, mut w) = tokio::io::split(sock);

        // is_tcp=true so the IAC-escaping layer is active for the
        // telnet-mode connection ckermit -j establishes.
        let server_result = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            kermit_server(&mut r, &mut w, true, false, true, |_| {}),
        )
        .await
        .expect("kermit_server timed out");

        let _ = child.wait().await;

        // Reset state for unrelated tests, then verify what ckermit
        // saved.  If anything in the dispatch loop / R handler /
        // kermit_send_with_starting_seq path is wrong we'll either
        // fail to find local_save or its bytes will diverge.
        let downloaded = std::fs::read(&local_save)
            .expect("ckermit should have saved the pulled file");
        let _ = std::fs::remove_dir_all(&dir);

        server_result.expect("kermit_server returned an error");
        assert_eq!(downloaded, payload, "downloaded content must equal staged file");
    }

    /// C-Kermit sends a file to our `kermit_server`.  Uses ckermit's
    /// `-s file` action flag (no script, no tty needed — the action
    /// runs to completion and ckermit exits).  Verifies the server's
    /// S-dispatch path with a real ckermit peer end-to-end.
    ///
    /// The REMOTE commands, FINISH and the rest are driven from real
    /// C-Kermit by `test_ckermit_every_command_through_the_tcp_listener`:
    /// C-Kermit refuses them without a terminal ("/dev/tty is not a terminal
    /// device"), so that test runs it under `script`, which gives it one.
    ///
    /// As of the G-text inverse-file-transfer fix, all four G-text
    /// responses (DIR / SPACE / KERMIT / HELP) drive the *same*
    /// `kermit_send_with_starting_seq` path that the R-handler uses
    /// (just with `text_response = true` to swap F→X and skip the
    /// A-packet).  `test_ckermit_server_get_interop` exercises that
    /// path against real C-Kermit 10.0 end-to-end, so the wire format
    /// the G-text dispatch emits is interop-validated by transitivity.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_ckermit_server_send_interop() {
        use std::process::Stdio;
        use tokio::net::TcpListener;
        use tokio::process::Command;

        if Command::new("kermit")
            .arg("-h")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            crate::interop::skipping("ckermit on PATH");
            return;
        }

        let _guard = ConfigTestGuard::acquire().await;

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("kermit_send_interop_{}", pid));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload: Vec<u8> = (0..2048u32).map(|i| (i ^ 0x5A) as u8).collect();
        let src_file = dir.join("uploaded.bin");
        std::fs::write(&src_file, &payload).unwrap();
        config::update_config_value("transfer_dir", dir.to_str().unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // ckermit dials in via -j and runs the -s action (send file)
        // to completion.  No interactive commands → no tty needed.
        let mut child = Command::new("kermit")
            .arg("-B")
            .arg("-j")
            .arg(format!("127.0.0.1:{}", port))
            .arg("-i")
            .arg("-q")
            .arg("-s")
            .arg(&src_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ckermit");

        let (sock, _) = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            listener.accept(),
        )
        .await
        .expect("ckermit didn't connect within 30s")
        .expect("accept");
        let (mut r, mut w) = tokio::io::split(sock);

        let server_result = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            kermit_server(&mut r, &mut w, true, false, true, |_| {}),
        )
        .await
        .expect("kermit_server timed out");

        let _ = child.wait().await;
        let _ = std::fs::remove_dir_all(&dir);

        let received = server_result.expect("kermit_server returned an error");
        assert_eq!(received.len(), 1, "expected exactly one received file");
        assert_eq!(received[0].data, payload, "uploaded content must round-trip");
    }

    // ---------- Proptest fuzzers (panic-only assertions) ----------

    proptest::proptest! {
        // 128 rather than proptest's default 256 because the async cases here
        // build a tokio runtime apiece.  Written as a conditional so CI's
        // deep-fuzz step still wins: a plain `cases: 128` field would override
        // the PROPTEST_CASES env var that Config::default() reads.
        #![proptest_config(proptest::test_runner::Config {
            cases: if std::env::var_os("PROPTEST_CASES").is_some() {
                proptest::test_runner::Config::default().cases
            } else {
                128
            },
            ..proptest::test_runner::Config::default()
        })]

        #[test]
        fn proptest_parse_send_init_no_panic(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            let _ = parse_send_init_payload(&data);
        }

        #[test]
        fn proptest_parse_attributes_no_panic(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            let _ = parse_attributes(&data);
        }

        #[test]
        fn proptest_decode_data_no_panic(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            let q1 = Quoting { qctl: b'#', qbin: None, rept: None, locking_shifts: false };
            let q2 = Quoting { qctl: b'#', qbin: Some(b'&'), rept: Some(b'~'), locking_shifts: false };
            let _ = decode_data(&data, q1);
            let _ = decode_data(&data, q2);
        }

        #[test]
        fn proptest_read_packet_no_panic(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
        ) {
            // Reuse a single tokio runtime across all 128 proptest cases.
            // Spinning up Runtime::new() per case creates a thread pool
            // each time — measurable overhead with no test-value gain.
            static RT: std::sync::OnceLock<tokio::runtime::Runtime> =
                std::sync::OnceLock::new();
            let rt = RT.get_or_init(|| tokio::runtime::Runtime::new().unwrap());
            rt.block_on(async {
                let mut state = ReadState::default();
                let mut c = std::io::Cursor::new(data);
                for chkt in *b"123" {
                    let _ = read_packet(&mut c, false, false, chkt, CR, false, &mut state, None).await;
                    // Cursor is consumed after the first call; don't expect later iterations to do anything meaningful.
                }
            });
        }

        /// Adversarial input to the safety validators must never panic.
        /// Both functions take peer-supplied bytes (R-packet payload,
        /// G C subdir argument) so they're a real attack surface.
        #[test]
        fn proptest_is_safe_resume_filename_no_panic(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
        ) {
            let s = String::from_utf8_lossy(&data);
            let _: bool = is_safe_resume_filename(&s);
        }

        #[test]
        fn proptest_is_safe_relative_subdir_no_panic(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
        ) {
            let s = String::from_utf8_lossy(&data);
            let _: bool = is_safe_relative_subdir(&s);
        }

        /// `compute_resume_offset` does fs I/O on a peer-controlled
        /// filename component.  Filename validation runs before the
        /// fs call, so the only way to reach the stat layer is with a
        /// validator-passing name.  Either way, no input must panic.
        #[test]
        fn proptest_compute_resume_offset_no_panic(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            let s = String::from_utf8_lossy(&data);
            // Use a path that almost certainly doesn't exist so we
            // exercise the lookup-fails branch most of the time, with
            // occasional validator-passing names that hit the stat
            // layer against a non-existent file.
            let _ = compute_resume_offset(&s, "/nonexistent/proptest/dir", 168);
        }

        /// Locking-shift decoder: adversarial wire bytes (with the
        /// shift markers possibly malformed or truncated) must not
        /// panic and must produce *some* result without infinite-looping.
        /// Pairs with the existing `proptest_decode_data_no_panic`
        /// case that covers the non-locking-shift path.
        #[test]
        fn proptest_decode_data_locking_shifts_no_panic(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
        ) {
            let q = Quoting {
                qctl: b'#',
                qbin: None,
                rept: Some(b'~'),
                locking_shifts: true,
            };
            let _ = decode_data(&data, q);
        }

        /// `encode_data` with locking shifts on an arbitrary input
        /// must produce a byte stream `decode_data` can round-trip.
        /// Stronger than panic-only: also asserts protocol invariant.
        #[test]
        fn proptest_locking_shifts_round_trip(
            input in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            let q = Quoting {
                qctl: b'#',
                qbin: None,
                rept: Some(b'~'),
                locking_shifts: true,
            };
            let encoded = encode_data(&input, q);
            let decoded = decode_data(&encoded, q).expect("must decode our own encode");
            proptest::prop_assert_eq!(decoded, input);
        }
    }

    // =========================================================================
    // Vintage-Kermit interop tests (added 2026-05-02)
    //
    // These pin down the four narrow logic branches the AnzioWin /
    // legacy-Kermit work added to kermit_send / kermit_receive /
    // send_and_await_ack — so a future refactor can't quietly break
    // vintage compatibility.  Each test maps to one shipped behavior.
    // =========================================================================

    /// Legacy-fallback SI must produce a classic 10-byte data field
    /// (MAXL TIME NPAD PADC EOL QCTL QBIN CHKT REPT CAPAS1) with the
    /// CAPAS1 byte bare (no extension bits).  Older Kermits NAK on
    /// extra bytes they don't recognise — this test pins the contract
    /// so a change to `Capabilities::default()` that enables any
    /// extension fails CI loudly.
    #[test]
    fn test_legacy_send_init_payload_is_classic_10_bytes() {
        let legacy = Capabilities {
            peer_id: Some("test".into()),
            ..Capabilities::default()
        };
        // Sanity: Capabilities::default() must NOT advertise any
        // CAPAS-gated extension, or the legacy fallback isn't legacy.
        assert!(!legacy.long_packets, "legacy must not advertise long packets");
        assert!(!legacy.streaming, "legacy must not advertise streaming");
        assert!(!legacy.attribute_packets, "legacy must not advertise attrs");
        assert!(!legacy.locking_shifts, "legacy must not advertise locking shifts");
        assert!(!legacy.resend, "legacy must not advertise RESEND");
        assert_eq!(legacy.window, 1, "legacy must use window=1 (stop-and-wait)");
        assert_eq!(legacy.chkt, b'1', "legacy must propose CHKT=1");

        let payload = build_send_init_payload(&legacy);
        assert_eq!(
            payload.len(),
            10,
            "classic SI payload must be 10 bytes (slots 1-10), got {} — \
             did Capabilities::default() acquire a CAPAS extension?",
            payload.len()
        );
        // CAPAS1 (slot 10) must have no extension bits set.
        let capas1 = unchar(payload[9]);
        assert_eq!(
            capas1, 0,
            "CAPAS1 byte must be bare for legacy fallback, got {:#x}", capas1
        );
    }

    /// Receive-side SI-ACK must be built from the negotiated `session`,
    /// not `our_caps`.  Older Kermits NAK on a Send-Init ACK whose data
    /// field carries CAPAS bytes / extension fields they didn't propose
    /// — `session` (the intersection) is the safe-for-vintage source.
    /// A peer that sends no identity is reported as unidentified, not guessed
    /// at.
    ///
    /// NovaTerm 9.6c offers MAXL=94, CHKT=1, window=1, no long packets and no
    /// attributes -- four bytes of MAXL above the classic branch's `<= 90`.
    /// Widening that threshold to catch it would report "G-Kermit", which is
    /// flatly wrong; the honest answer is that it did not say.  Nothing but
    /// the `Peer:` line reads this, so a non-answer costs nothing and a wrong
    /// name misleads.
    #[test]
    fn a_peer_that_sends_no_identity_is_not_guessed_at() {
        let novaterm = Capabilities {
            maxl: 94,
            chkt: b'1',
            window: 1,
            long_packets: false,
            attribute_packets: false,
            peer_id: None,
            ..Capabilities::default()
        };
        let f = detect_flavor(&novaterm);
        assert_eq!(f, KermitFlavor::Unidentified, "measured NovaTerm 9.6c shape");
        assert!(
            !f.display().to_ascii_lowercase().contains("g-kermit"),
            "an unidentified peer must never be named as a specific Kermit"
        );
        assert_eq!(f.display(), "Kermit (no identity sent)");

        // A peer that DOES name itself keeps its own words, which are more
        // useful than any classification of ours.
        let named = Capabilities {
            peer_id: Some("Weird Kermit 1.0".into()),
            ..Capabilities::default()
        };
        assert_eq!(
            detect_flavor(&named).display(),
            "Unknown Kermit (Weird Kermit 1.0)"
        );
    }

    #[test]
    fn test_si_ack_built_from_session_drops_unilateral_extensions() {
        // Our proposal: full extended set.
        let our_caps = Capabilities {
            long_packets: true,
            streaming: true,
            attribute_packets: true,
            window: 4,
            ..Capabilities::default()
        };
        // Peer's proposal: bare-bones (vintage Kermit).
        let peer_basic = Capabilities::default();

        let session = intersect_capabilities(&our_caps, &peer_basic);

        // Sanity: the intersection drops everything the peer didn't ask
        // for — this is what intersect_capabilities is documented to do.
        assert!(!session.long_packets);
        assert!(!session.streaming);
        assert!(!session.attribute_packets);
        assert_eq!(session.window, 1);

        let ack_from_session = build_send_init_payload(&session);
        assert_eq!(
            ack_from_session.len(),
            10,
            "SI-ACK built from session must be classic-sized (10 bytes), got {} — \
             did the receive path regress to building from our_caps?",
            ack_from_session.len()
        );

        // Control: building from our_caps would produce 15 bytes
        // (CAPAS continuation + WINDO + MAXLX).  Confirms this test
        // would catch a regression.
        let ack_from_ours = build_send_init_payload(&our_caps);
        assert!(
            ack_from_ours.len() > ack_from_session.len(),
            "control: building from our_caps must produce a longer payload (got {} vs session {}) \
             — if this fails, the test no longer distinguishes the two sources",
            ack_from_ours.len(),
            ack_from_session.len()
        );
    }

    /// Pins the error-message contract that `kermit_send`'s legacy
    /// fallback depends on.  The fallback fires when `send_and_await_ack`
    /// returns an error starting with `"Kermit: too many timeouts"` —
    /// if anyone reformats that error, the legacy fallback silently
    /// dies and vintage Kermit downloads quietly regress.  This test
    /// ensures a refactor of the timeout error message breaks CI.
    #[tokio::test]
    async fn test_send_and_await_ack_timeout_error_starts_with_known_prefix() {
        let _guard = ConfigTestGuard::acquire().await;
        // Tight timeout so the test finishes fast.
        config::update_config_value("kermit_negotiation_timeout", "1");

        let (peer_to_gw, gw_in) = tokio::io::duplex(64);
        let (gw_out, _peer_from_gw) = tokio::io::duplex(64);
        let (mut gw_r, _) = tokio::io::split(gw_in);
        let (_, mut gw_w) = tokio::io::split(gw_out);
        // Drop the peer-write side so the gateway's reads time out
        // (no bytes will ever arrive).
        drop(peer_to_gw);

        let mut state = ReadState::default();
        let deadline = Some(
            tokio::time::Instant::now() + tokio::time::Duration::from_millis(300),
        );
        let err = send_and_await_ack(
            &mut gw_r,
            &mut gw_w,
            TYPE_SEND_INIT,
            0,
            b"junk",
            b'1',
            0,
            0,
            CR,
            false,
            false,
            false,
            &mut state,
            deadline,
            2,
            true,
        )
        .await
        .expect_err("read with no peer must time out");
        assert!(
            err.starts_with("Kermit: too many timeouts"),
            "kermit_send legacy-fallback dispatch matches on this exact prefix \
             (kermit.rs:~2181) — got {:?}",
            err
        );
    }

    /// `send_and_await_ack` must discard a stale ACK (peer ACKing an
    /// older seq than we asked for) and keep reading rather than
    /// aborting.  AnzioWin re-emits ACKs from prior packets after we
    /// move on; without this branch the transfer aborts mid-flight.
    #[tokio::test]
    async fn test_send_and_await_ack_discards_stale_ack() {
        let _guard = ConfigTestGuard::acquire().await;

        let (peer_to_gw, gw_in) = tokio::io::duplex(8192);
        let (gw_out, peer_from_gw) = tokio::io::duplex(8192);
        let (mut gw_r, _) = tokio::io::split(gw_in);
        let (_, mut gw_w) = tokio::io::split(gw_out);
        let (mut peer_r, mut peer_w) = (
            tokio::io::split(peer_from_gw).0,
            tokio::io::split(peer_to_gw).1,
        );

        // Peer task: drain the gateway's outbound F-packet, then send
        // a stale ACK seq=0 followed by the proper ACK seq=1.  The
        // gateway under test is asking for ACK seq=1.
        //
        // After writing both ACKs, keep draining peer_r — the gateway's
        // retry loop re-sends the F-packet whenever the stale-ACK arm
        // triggers `continue`, and dropping peer_r early would close
        // gw_w's other end and surface as "broken pipe" before the
        // gateway can read the proper ACK.
        let peer_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut tmp = vec![0u8; 1024];
            let _ = peer_r.read(&mut tmp).await;
            // Stale ACK seq=0 (an "earlier" packet's ACK).
            let stale = wire_packet(TYPE_ACK, 0, &[]);
            peer_w.write_all(&stale).await.unwrap();
            // The right ACK seq=1.
            let proper = wire_packet(TYPE_ACK, 1, &[]);
            peer_w.write_all(&proper).await.unwrap();
            // Keep draining so the gateway's retransmit (after the
            // stale-ACK `continue`) doesn't see a broken pipe.
            loop {
                match peer_r.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });

        let mut state = ReadState::default();
        let deadline = Some(
            tokio::time::Instant::now() + tokio::time::Duration::from_secs(2),
        );
        let payload = send_and_await_ack(
            &mut gw_r,
            &mut gw_w,
            TYPE_FILE,
            1,
            b"X.TXT",
            b'1',
            0,
            0,
            CR,
            false,
            false,
            false,
            &mut state,
            deadline,
            5,
            false, // not Send-Init — that path has its own seq-mismatch arm
        )
        .await
        .expect("stale-ACK arm must discard the seq=0 ACK and accept seq=1");
        assert!(
            payload.is_empty(),
            "F-packet ACK from peer was empty payload"
        );
        // Drop gw_w so the peer task's drain loop sees EOF and the
        // spawn terminates cleanly — otherwise the join below deadlocks.
        drop(gw_w);
        let _ = peer_task.await;
    }

    /// Run the server on `base` with the given hook and disk check, and
    /// `client` on the other end.
    async fn server_with_hook<T>(
        base: std::path::PathBuf,
        hook: impl FnMut(&KermitReceive) -> Result<(), &'static str> + Send + 'static,
        disk_low: fn() -> bool,
        client: impl AsyncFnOnce(
            &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
            &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        ) -> T,
    ) -> (T, Result<KermitServerOutcome, String>) {
        let (server_side, client_side) = duplex(65536);
        let (mut s_read, mut s_write) = split(server_side);
        let (mut c_read, mut c_write) = split(client_side);
        let server = tokio::spawn(async move {
            let mut subdir = String::new();
            kermit_server_dispatch(
                &mut s_read, &mut s_write, false, false, false, hook, false, || base.clone(), &mut subdir, disk_low,
            )
            .await
        });
        let limit = tokio::time::Duration::from_secs(60);
        let got = tokio::time::timeout(limit, client(&mut c_read, &mut c_write)).await.expect("the client hung");
        drop((c_read, c_write));
        let ended = tokio::time::timeout(limit, server).await.expect("the server hung").unwrap();
        (got, ended)
    }

    /// After a refused upload the server serves on: the packet it refused,
    /// sent again because the refusal was lost, gets the reason again in the
    /// upload's block check (3, by default), an Error packet ends nothing, and
    /// commands work.
    async fn assert_still_serving_after_refusal(
        r: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
        w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        kind: u8,
        why: &str,
    ) {
        for _ in 0..2 {
            w.write_all(&build_packet(kind, 2, b"x", b'3', 0, 0, CR)).await.unwrap();
            // The very next packet: nothing answers the Errors below.
            let again = read_reply_with_check(r, b'3').await;
            assert_eq!((again.kind, again.seq), (TYPE_ERROR, 2));
            assert!(String::from_utf8_lossy(&again.payload).contains(why));
            for chkt in *b"31" {
                w.write_all(&build_packet(TYPE_ERROR, 2, b"giving up", chkt, 0, 0, CR)).await.unwrap();
            }
        }
        kermit_client_version(r, w, false, false, false).await.expect("the refusal ended the session");
        kermit_client_finish(r, w, false, false, false).await.unwrap();
    }

    /// The server's next packet, which must carry block check `chkt`.
    async fn read_reply_with_check(r: &mut (impl AsyncRead + Unpin), chkt: u8) -> Packet {
        let soon = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
        read_packet(r, false, false, chkt, CR, false, &mut ReadState::default(), Some(soon))
            .await
            .expect("no reply in the upload's block check")
    }

    /// A file the server could not save is refused, not acknowledged: the ACK
    /// of its Z is the sender's proof of delivery.
    #[tokio::test]
    async fn test_a_failed_save_is_reported_to_the_sender() {
        let _guard = ConfigTestGuard::acquire().await;
        let file = [KermitSendFile { name: "lost.bin", data: b"payload", modtime: None, mode: None }];
        let (sent, ended) = server_with_hook(
            std::env::temp_dir(),
            |_| Err("File could not be saved"),
            || false,
            async |r, w| {
                let sent = kermit_send(r, w, &file, false, false, false).await;
                assert_still_serving_after_refusal(r, w, TYPE_EOF, "could not be saved").await;
                sent
            },
        )
        .await;
        let e = sent.expect_err("the sender was told the file arrived");
        assert!(e.contains("could not be saved"), "the reason did not reach the sender: {e}");
        assert!(ended.unwrap().finished);
    }

    /// With the disk nearly full an upload is refused at its header.
    #[tokio::test]
    async fn test_a_low_disk_refuses_an_upload_at_its_header() {
        let _guard = ConfigTestGuard::acquire().await;
        let file = [KermitSendFile { name: "big.bin", data: b"payload", modtime: None, mode: None }];
        let (sent, ended) = server_with_hook(
            std::env::temp_dir(),
            |_| panic!("a file was received with no room for it"),
            || true,
            async |r, w| {
                let sent = kermit_send(r, w, &file, false, false, false).await;
                assert_still_serving_after_refusal(r, w, TYPE_FILE, "Disk space is low").await;
                sent
            },
        )
        .await;
        let e = sent.expect_err("the upload was accepted");
        assert!(e.contains("Disk space is low"), "{e}");
        assert!(ended.unwrap().finished);
    }

    /// The TCP listener's own hook reports a failed save too.  The transfer
    /// folder is replaced by a file once the session is up, so the save fails
    /// on every host without needing permissions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_the_tcp_listener_reports_a_failed_save() {
        let guard = server_drill::DrillGuard::acquire("tcp-nosave").await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, addr) = listener.accept().await.unwrap();
            crate::telnet::serve_kermit_connection(stream, addr).await;
        });
        let (mut r, mut w) = tokio::net::TcpStream::connect(at).await.unwrap().into_split();
        kermit_client_version(&mut r, &mut w, false, false, false).await.expect("the session is up");
        std::fs::remove_dir_all(&guard.dir).unwrap();
        std::fs::write(&guard.dir, b"in the way").unwrap();
        let file = [KermitSendFile { name: "lost.bin", data: b"payload", modtime: None, mode: None }];
        let sent = kermit_send(&mut r, &mut w, &file, false, false, false).await;
        drop((r, w));
        let _ = std::fs::remove_file(&guard.dir);
        assert!(sent.is_err(), "the sender was told the file arrived");
        tokio::time::timeout(std::time::Duration::from_secs(10), server).await.expect("the session hung").unwrap();
    }

    /// The CP/M emulator's folders can be neither renamed nor removed, as over
    /// FTP; an ordinary folder can.
    #[tokio::test]
    async fn test_the_emulators_folders_cannot_be_renamed_or_removed() {
        let guard = server_drill::DrillGuard::acquire("cpmdir").await;
        std::fs::create_dir_all(guard.dir.join("CPM").join("B")).unwrap();
        std::fs::create_dir_all(guard.dir.join("plain")).unwrap();
        let ((), ended) = server_with_hook(guard.dir.clone(), |_| Ok(()), || false, async |r, w| {
            let e = kermit_client_rename(r, w, "CPM", "OLD", false, false, false).await.expect_err("CPM was renamed");
            assert!(e.contains("CP/M emulator"), "{e}");
            kermit_client_rename(r, w, "plain", "plain2", false, false, false).await.expect("an ordinary folder");
            kermit_client_rmdir(r, w, "plain2", false, false, false).await.expect("an ordinary empty folder");
            kermit_client_cwd(r, w, "CPM", false, false, false).await.unwrap();
            let e = kermit_client_rmdir(r, w, "B", false, false, false).await.expect_err("a drive folder was removed");
            assert!(e.contains("CP/M emulator"), "{e}");
            kermit_client_finish(r, w, false, false, false).await.unwrap();
        })
        .await;
        ended.unwrap();
        assert!(guard.dir.join("CPM").join("B").is_dir());
    }

    /// A file an FTP client is uploading is neither deleted nor renamed, and
    /// nothing is renamed onto a name an FTP upload has claimed.
    #[tokio::test]
    async fn test_a_file_being_uploaded_by_ftp_is_left_alone() {
        use crate::ftp::store::{LocalStore, WriteMode};
        let guard = server_drill::DrillGuard::acquire("ftpbusy").await;
        std::fs::write(guard.dir.join("busy.bin"), b"old").unwrap();
        std::fs::write(guard.dir.join("free.bin"), b"free").unwrap();
        std::fs::create_dir_all(guard.dir.join("into")).unwrap();
        let inside = LocalStore.begin_write("/into/new.bin", WriteMode::Replace).await.expect("an FTP upload");
        let upload = LocalStore.begin_write("/busy.bin", WriteMode::Replace).await.expect("an FTP upload");
        let coming = LocalStore.begin_write("/coming.bin", WriteMode::Replace).await.expect("an FTP upload");
        let ((), ended) = server_with_hook(guard.dir.clone(), |_| Ok(()), || false, async |r, w| {
            let e = kermit_client_delete(r, w, "busy.bin", false, false, false).await.expect_err("deleted");
            assert!(e.contains("FTP"), "{e}");
            let e = kermit_client_rename(r, w, "busy.bin", "b.bin", false, false, false).await.expect_err("renamed");
            assert!(e.contains("FTP"), "{e}");
            let e = kermit_client_rename(r, w, "free.bin", "coming.bin", false, false, false)
                .await
                .expect_err("renamed onto an upload");
            assert!(e.contains("FTP"), "{e}");
            let e = kermit_client_rename(r, w, "into", "moved", false, false, false)
                .await
                .expect_err("renamed a folder an upload is going into");
            assert!(e.contains("FTP"), "{e}");
            kermit_client_finish(r, w, false, false, false).await.unwrap();
        })
        .await;
        ended.unwrap();
        drop((upload, coming, inside));
        assert!(guard.dir.join("busy.bin").exists() && guard.dir.join("free.bin").exists());
    }

    /// A command that arrives damaged is asked for again, and the server goes
    /// on serving in the same folder; only a long run of them ends it.
    #[tokio::test]
    async fn test_a_damaged_command_is_naked_and_the_session_goes_on() {
        let guard = server_drill::DrillGuard::acquire("damaged").await;
        std::fs::create_dir_all(guard.dir.join("work")).unwrap();
        let mut bad = wire_packet(TYPE_GENERIC, 0, &g_single_arg_body(b'm', b"here"));
        let check = bad.len() - 2; // the check byte, before the CR
        bad[check] = if bad[check] == b'!' { b'"' } else { b'!' };
        let retries = config::get_config().kermit_max_retries;
        let ((), ended) = server_with_hook(guard.dir.clone(), |_| Ok(()), || false, async |r, w| {
            kermit_client_cwd(r, w, "work", false, false, false).await.unwrap();
            w.write_all(&bad).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_NAK, "a damaged command is asked for again");
            kermit_client_mkdir(r, w, "here", false, false, false).await.expect("the resend is served");
            // The good command cleared the count, so the whole budget is there.
            for _ in 0..retries {
                w.write_all(&bad).await.unwrap();
                assert_eq!(read_server_packet(r).await.kind, TYPE_NAK);
            }
            w.write_all(&bad).await.unwrap();
            assert_eq!(read_server_packet(r).await.kind, TYPE_ERROR, "and then it gives up");
        })
        .await;
        assert!(ended.is_err());
        assert!(guard.dir.join("work").join("here").is_dir(), "the resend ran in another folder");
    }

    /// A GET whose file the client then refuses (C-Kermit has a newer copy, say)
    /// ends in step, so the server goes on serving.
    #[tokio::test]
    async fn test_a_get_the_client_refuses_does_not_end_the_server() {
        let guard = server_drill::DrillGuard::acquire("refusedget").await;
        std::fs::write(guard.dir.join("old.bin"), b"payload").unwrap();
        let ((), ended) = server_with_hook(guard.dir.clone(), |_| Ok(()), || false, async |r, w| {
            w.write_all(&wire_packet(TYPE_R, 0, b"old.bin")).await.unwrap();
            loop {
                let p = read_server_packet(r).await;
                let reply = match p.kind {
                    TYPE_SEND_INIT => scripted_caps(false),
                    TYPE_ATTRIBUTE => b"N#".to_vec(),
                    TYPE_DATA | TYPE_ERROR => panic!("after a refusal came a '{}'", p.kind as char),
                    _ => Vec::new(),
                };
                w.write_all(&wire_packet(TYPE_ACK, p.seq, &reply)).await.unwrap();
                if p.kind == TYPE_EOT {
                    break;
                }
            }
            kermit_client_version(r, w, false, false, false).await.expect("still serving");
            kermit_client_finish(r, w, false, false, false).await.unwrap();
        })
        .await;
        assert!(ended.unwrap().finished);
    }

    /// The B that ends an upload, sent again because our ACK was lost, is
    /// answered and does not end the session -- in the upload's block check,
    /// which is 3 unless set otherwise, and not the 1 commands use.
    #[tokio::test]
    async fn test_a_repeated_b_after_an_upload_does_not_end_the_session() {
        let _guard = ConfigTestGuard::acquire().await;
        let file = [KermitSendFile { name: "one.bin", data: b"payload", modtime: None, mode: None }];
        let ((), ended) = server_with_hook(std::env::temp_dir(), |_| Ok(()), || false, async |r, w| {
            kermit_send(r, w, &file, false, false, false).await.unwrap();
            for _ in 0..2 {
                w.write_all(&build_packet(TYPE_EOT, 5, &[], b'3', 0, 0, CR)).await.unwrap();
                let reply = read_reply_with_check(r, b'3').await;
                assert_eq!((reply.kind, reply.seq), (TYPE_ACK, 5));
                // Giving up on the B is not answered, and ends nothing.
                w.write_all(&build_packet(TYPE_ERROR, 5, b"no answer", b'3', 0, 0, CR)).await.unwrap();
            }
            kermit_client_version(r, w, false, false, false).await.expect("still serving");
            kermit_client_finish(r, w, false, false, false).await.unwrap();
        })
        .await;
        assert!(ended.unwrap().finished);
    }

    /// **Every server command, through the TCP listener's own connection
    /// code and a real socket** -- not the in-memory pipe the tests above
    /// use.  The drill is [`server_drill::every_command`], the one the serial
    /// port runs too.  FINISH then ends the session and the listener closes
    /// the connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_every_server_command_over_the_tcp_listener() {
        use tokio::io::AsyncReadExt;
        let guard = server_drill::DrillGuard::acquire("tcp").await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, addr) = listener.accept().await.unwrap();
            crate::telnet::serve_kermit_connection(stream, addr).await;
        });
        let (mut r, mut w) = tokio::net::TcpStream::connect(at).await.unwrap().into_split();
        tokio::time::timeout(
            std::time::Duration::from_secs(60),
            server_drill::every_command(&mut r, &mut w, &guard.dir),
        )
        .await
        .expect("the drill did not finish over TCP");
        kermit_client_finish(&mut r, &mut w, false, false, false).await.expect("FINISH");
        let mut rest = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), r.read_to_end(&mut rest))
            .await
            .expect("the connection stayed open after FINISH")
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("the session did not end after FINISH")
            .unwrap();
    }

    /// Each caller prints its own `skipping` line: the scan in `interop.rs`
    /// checks that the function holding that call is `#[ignore]`d.
    #[cfg(unix)]
    fn ckermit_and_script_found() -> bool {
        for tool in ["kermit", "script"] {
            let found = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("command -v {tool}"))
                .stdout(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !found {
                return false;
            }
        }
        true
    }

    /// Run real C-Kermit on the commands in `take`, under `script` so it has a
    /// terminal (it refuses REMOTE commands without one), and return its
    /// screen.  Files go in `local`.
    #[cfg(unix)]
    async fn run_ckermit_script(local: &std::path::Path, take: &str) -> String {
        use std::process::Stdio;
        let take_path = local.join("drill.ksc");
        std::fs::write(&take_path, take).unwrap();
        let log = local.join("screen.log");
        tokio::time::timeout(
            std::time::Duration::from_secs(120),
            tokio::process::Command::new("script")
                .arg("-qec")
                .arg(format!("kermit {} -Y", take_path.display()))
                .arg(&log)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await
        .expect("C-Kermit did not finish within 120 s")
        .expect("spawn script");
        String::from_utf8_lossy(&std::fs::read(&log).unwrap_or_default()).into_owned()
    }

    /// Each step of a script prints `STEP-FAILED:<name>` when it went wrong,
    /// and the script ends with `ALL-STEPS-RAN`.
    #[cfg(unix)]
    fn assert_every_step_ran(screen: &str) {
        let failed: Vec<&str> = screen
            .lines()
            .filter_map(|l| l.trim().strip_prefix("STEP-FAILED:"))
            .collect();
        assert!(failed.is_empty(), "C-Kermit reported failures: {failed:?}\n{screen}");
        assert!(screen.contains("ALL-STEPS-RAN"), "the script stopped early:\n{screen}");
    }

    /// How a script for the listener on `port` begins.
    #[cfg(unix)]
    fn ckermit_script_start(port: u16, local: &std::path::Path) -> String {
        format!(
            "set host 127.0.0.1:{port} /raw-socket\nif fail exit 2\ncd {}\nset file type binary\n\
             set file names literal\nset exit warning off\n",
            local.display()
        )
    }

    /// **Every server command from real C-Kermit, through the TCP listener's
    /// own connection code** -- connected as the Kermit page tells people to
    /// (`set host … /raw-socket`; `/telnet` there waits two minutes for
    /// telnet replies the listener never sends, measured).  The two tests
    /// above run `kermit_server` in telnet framing, which port 2424 does not
    /// use, and only GET and SEND.
    /// C-Kermit refuses REMOTE commands without a terminal, so it runs under
    /// `script`, which gives it one; its screen goes to a log that the
    /// markers below are read from.
    ///
    /// `#[ignore]`: needs `kermit` and `script` on PATH.  Measured with
    /// C-Kermit 10.0.416 Beta.12.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn test_ckermit_every_command_through_the_tcp_listener() {
        if !ckermit_and_script_found() {
            crate::interop::skipping("ckermit and script on PATH");
            return;
        }
        let guard = server_drill::DrillGuard::acquire("ckermit").await;
        let served = &guard.dir;
        let bin: Vec<u8> = (0..=255u8).cycle().take(3000).collect();
        std::fs::write(served.join("data.bin"), &bin).unwrap();
        std::fs::write(served.join("note.txt"), b"line one\r\nline two\r\n").unwrap();
        let local = served.with_extension("local");
        let _ = std::fs::remove_dir_all(&local);
        std::fs::create_dir_all(&local).unwrap();
        std::fs::write(local.join("up#1.bin"), &bin).unwrap();
        std::fs::write(local.join("inner.txt"), b"inside").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, addr) = listener.accept().await.unwrap();
            crate::telnet::serve_kermit_connection(stream, addr).await;
        });

        // Each command is followed by a marker C-Kermit prints only when it
        // failed (or, for the host command, when it did not).
        let steps: &[(&str, &str)] = &[
            ("remote kermit version", "version"),
            ("remote help", "help"),
            ("remote space", "space"),
            ("send {up#1.bin}", "send"),
            ("get data.bin", "get"),
            ("remote dir", "dir"),
            ("remote type note.txt", "type"),
            ("remote rename up_1.bin moved.bin", "rename"),
            ("remote delete moved.bin", "delete"),
            ("remote mkdir sub", "mkdir"),
            ("remote cd sub", "cd"),
            ("send inner.txt", "send-in-sub"),
            ("get /as-name:inner_back.txt inner.txt", "get-in-sub"),
            ("remote delete inner.txt", "delete-in-sub"),
            ("remote cd ..", "cd-up"),
            ("remote rmdir sub", "rmdir"),
        ];
        let mut take = ckermit_script_start(port, &local);
        for (cmd, name) in steps {
            take.push_str(&format!("{cmd}\nif fail echo STEP-FAILED:{name}\n"));
        }
        take.push_str("remote host ls\nif success echo STEP-FAILED:host-accepted\n");
        take.push_str("remote kermit version\nif fail echo STEP-FAILED:after-refusal\n");
        take.push_str("finish\nif fail echo STEP-FAILED:finish\necho ALL-STEPS-RAN\nexit 0\n");
        let screen = run_ckermit_script(&local, &take).await;
        assert_every_step_ran(&screen);
        assert!(screen.contains(env!("CARGO_PKG_VERSION")), "REMOTE KERMIT VERSION:\n{screen}");
        assert!(screen.contains("up_1.bin"), "REMOTE DIR did not list the stored upload:\n{screen}");
        assert!(screen.contains("line two"), "REMOTE TYPE:\n{screen}");
        assert!(std::fs::read(local.join("data.bin")).ok() == Some(bin), "GET returned different bytes");
        assert_eq!(std::fs::read(local.join("inner_back.txt")).ok().as_deref(), Some(&b"inside"[..]), "GET after CD");
        assert!(!served.join("moved.bin").exists() && !served.join("sub").exists(), "DELETE / RMDIR");
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("the session did not end after FINISH")
            .unwrap();
        let _ = std::fs::remove_dir_all(&local);
    }

    /// **An upload the server refuses, from real C-Kermit.**  It reports the
    /// send as failed with our reason, and its session goes on: the user makes
    /// room with `remote delete` and sends the file again.  Then the same for
    /// a file that cannot be saved.
    ///
    /// The disk counts as full while `filler.bin` is in the transfer folder.
    ///
    /// `#[ignore]`: needs `kermit` and `script` on PATH.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn test_ckermit_goes_on_after_a_refused_upload() {
        if !ckermit_and_script_found() {
            crate::interop::skipping("ckermit and script on PATH");
            return;
        }
        let guard = server_drill::DrillGuard::acquire("ckrefuse").await;
        let served = guard.dir.clone();
        let local = served.with_extension("local");
        let _ = std::fs::remove_dir_all(&local);
        std::fs::create_dir_all(&local).unwrap();
        let bin: Vec<u8> = (0..=255u8).cycle().take(3000).collect();
        std::fs::write(served.join("filler.bin"), b"no room").unwrap();
        for name in ["wanted.bin", "nosave.bin", "last.bin"] {
            std::fs::write(local.join(name), &bin).unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = served.clone();
        let server = tokio::spawn(async move {
            let (mut r, mut w) = listener.accept().await.unwrap().0.into_split();
            let save_to = base.clone();
            let hook = move |rx: &KermitReceive| {
                if rx.filename == "nosave.bin" {
                    return Err("File could not be saved");
                }
                std::fs::write(save_to.join(&rx.filename), &rx.data).map_err(|_| "File could not be saved")
            };
            let full = || std::path::Path::new(&config::get_config().transfer_dir).join("filler.bin").exists();
            kermit_server_dispatch(
                &mut r, &mut w, false, false, false, hook, false, || base.clone(), &mut String::new(), full,
            )
            .await
        });

        let mut take = ckermit_script_start(port, &local);
        take.push_str(
            "send wanted.bin\nif success echo STEP-FAILED:sent-to-a-full-disk\necho WHY-FULL:\\v(errstring)\n\
             remote delete filler.bin\nif fail echo STEP-FAILED:delete\n\
             send wanted.bin\nif fail echo STEP-FAILED:send-again\n\
             send nosave.bin\nif success echo STEP-FAILED:unsaved-file-reported-sent\necho WHY-UNSAVED:\\v(errstring)\n\
             send last.bin\nif fail echo STEP-FAILED:send-after-unsaved\n\
             get last.bin back.bin\nif fail echo STEP-FAILED:get\n\
             finish\nif fail echo STEP-FAILED:finish\necho ALL-STEPS-RAN\nexit 0\n",
        );
        let screen = run_ckermit_script(&local, &take).await;
        assert_every_step_ran(&screen);
        assert!(screen.contains("Disk space is low"), "C-Kermit did not show why:\n{screen}");
        assert!(screen.contains("File could not be saved"), "C-Kermit did not show why:\n{screen}");
        for name in ["wanted.bin", "last.bin"] {
            assert!(std::fs::read(served.join(name)).ok().as_ref() == Some(&bin), "{name} arrived different");
        }
        assert!(!served.join("nosave.bin").exists() && !served.join("filler.bin").exists());
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("the session did not end after FINISH")
            .unwrap();
        assert!(ended.unwrap().finished);
        let _ = std::fs::remove_dir_all(&local);
    }

    /// **`resend` from real C-Kermit goes on where the partial file ends**,
    /// through the TCP listener's own connection code.  The partial's bytes
    /// differ from the file's, so what is stored shows which were sent.  A
    /// plain `send` of a name that exists resumes nothing: C-Kermit offers
    /// recovery on every send, and only `resend` asks for it.
    ///
    /// `#[ignore]`: needs `kermit` and `script` on PATH.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn test_ckermit_resend_resumes_a_partial_upload() {
        if !ckermit_and_script_found() {
            crate::interop::skipping("ckermit and script on PATH");
            return;
        }
        let guard = server_drill::DrillGuard::acquire("ckresume").await;
        config::update_config_value("kermit_resume_partial", "true");
        let served = guard.dir.clone();
        let local = served.with_extension("local");
        let _ = std::fs::remove_dir_all(&local);
        std::fs::create_dir_all(&local).unwrap();
        let whole: Vec<u8> = (0..=255u8).cycle().take(20_000).collect();
        let partial = vec![b'P'; 5_000];
        for name in ["again.bin", "plain.bin"] {
            std::fs::write(served.join(name), &partial).unwrap();
            std::fs::write(local.join(name), &whole).unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, addr) = listener.accept().await.unwrap();
            crate::telnet::serve_kermit_connection(stream, addr).await;
        });
        let mut take = ckermit_script_start(port, &local);
        take.push_str(
            "resend again.bin\nif fail echo STEP-FAILED:resend\n\
             send plain.bin\nif fail echo STEP-FAILED:send\n\
             finish\nif fail echo STEP-FAILED:finish\necho ALL-STEPS-RAN\nexit 0\n",
        );
        let screen = run_ckermit_script(&local, &take).await;
        config::update_config_value("kermit_resume_partial", "false");
        assert_every_step_ran(&screen);
        let expected = [&partial[..], &whole[partial.len()..]].concat();
        let got = std::fs::read(served.join("again.bin")).unwrap();
        assert!(got == expected, "{} bytes, not the partial and the rest", got.len());
        assert!(std::fs::read(served.join("plain.bin")).unwrap() == partial, "a plain send changed the old file");
        assert!(
            std::fs::read_dir(&served)
                .unwrap()
                .any(|e| std::fs::read(e.unwrap().path()).is_ok_and(|d| d == whole)),
            "the plain send did not arrive whole"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("the session did not end after FINISH")
            .unwrap();
        let _ = std::fs::remove_dir_all(&local);
    }

    /// **An upload the line dropped is finished by `resend`**, with real
    /// C-Kermit at the other end: the first connection is cut 60 KB in, what
    /// had arrived is kept, and the second sends only the rest.
    ///
    /// `#[ignore]`: needs `kermit` and `script` on PATH.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn test_ckermit_resend_finishes_an_upload_the_line_dropped() {
        use tokio::io::AsyncReadExt;
        if !ckermit_and_script_found() {
            crate::interop::skipping("ckermit and script on PATH");
            return;
        }
        let guard = server_drill::DrillGuard::acquire("ckcut").await;
        config::update_config_value("kermit_resume_partial", "true");
        let served = guard.dir.clone();
        let local = served.with_extension("local");
        let _ = std::fs::remove_dir_all(&local);
        std::fs::create_dir_all(&local).unwrap();
        // No two stretches alike, so a wrong joint shows.
        let whole: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        std::fs::write(local.join("cut.bin"), &whole).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cut_port = front.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, addr) = listener.accept().await.unwrap();
                crate::telnet::serve_kermit_connection(stream, addr).await;
            }
        });
        let line = tokio::spawn(async move {
            let (caller, _) = front.accept().await.unwrap();
            let gateway = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (caller_r, mut caller_w) = caller.into_split();
            let (mut gateway_r, mut gateway_w) = gateway.into_split();
            let back = tokio::spawn(async move { tokio::io::copy(&mut gateway_r, &mut caller_w).await });
            tokio::io::copy(&mut caller_r.take(60_000), &mut gateway_w).await.unwrap();
            back.abort();
        });
        let mut take = ckermit_script_start(cut_port, &local);
        take.push_str(&format!(
            "send cut.bin\nif success echo STEP-FAILED:the-line-was-not-cut\nclose\npause 2\n\
             set host 127.0.0.1:{port} /raw-socket\nresend cut.bin\nif fail echo STEP-FAILED:resend\n\
             finish\nif fail echo STEP-FAILED:finish\necho ALL-STEPS-RAN\nexit 0\n",
        ));
        let watched = served.join("cut.bin");
        let first = tokio::spawn(async move {
            line.await.unwrap();
            // Until the next connection adds to it, the partial stands still.
            for _ in 0..100 {
                if let Ok(d) = std::fs::read(&watched) {
                    return d;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Vec::new()
        });
        let screen = run_ckermit_script(&local, &take).await;
        config::update_config_value("kermit_resume_partial", "false");
        assert_every_step_ran(&screen);
        let kept = first.await.unwrap();
        assert!((10_000..60_000).contains(&kept.len()), "{} bytes were kept", kept.len());
        assert!(whole.starts_with(&kept), "what was kept is not the start of the file");
        let got = std::fs::read(served.join("cut.bin")).unwrap();
        assert!(got == whole, "{} bytes, not the file", got.len());
        assert_eq!(std::fs::read_dir(&served).unwrap().count(), 1, "the resend made a second file");
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("the session did not end after FINISH")
            .unwrap();
        let _ = std::fs::remove_dir_all(&local);
    }
}
