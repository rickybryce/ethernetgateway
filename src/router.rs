//! Which address is this machine's router?
//!
//! The `disable_gateway_connections` rule refuses connections that appear to
//! come from the LAN's router, because traffic forwarded in from outside often
//! arrives wearing that source address.  It used to *assume* the router was
//! `x.x.x.1`, which is a convention, not a fact: plenty of networks put the
//! router on `.254`, and plenty of ordinary machines sit on `.1`.  So the
//! assumption both missed the address it meant to block and blocked an address
//! it did not mean to.
//!
//! This module asks the operating system instead — the default route's next
//! hop, which is exactly the address the router's traffic arrives from — and
//! the allowlist blocks precisely that.  The `.1` heuristic survives only as
//! the fallback for a host where the query fails, so the setting never becomes
//! silently weaker than it was.
//!
//! **The query never runs on the connection path.**  Two of the three
//! platforms answer by running a small system command, and a connection check
//! must not be able to block on a subprocess; the probe runs once on a
//! background thread at startup (and on each restart), and the accept path only
//! ever reads the cached answer.  Until the first probe lands the cache is
//! empty, which means the fallback — the same behaviour this code replaces.
//!
//! Detection per platform, all from documented, stable interfaces:
//!
//! * **Linux** — `/proc/net/route` and `/proc/net/ipv6_route`, read directly.
//!   No subprocess at all.
//! * **macOS / BSD** — `route -n get default`, whose `gateway:` line is the
//!   next hop (the same call every macOS networking guide uses).
//! * **Windows** — `route print`, taking the `0.0.0.0 0.0.0.0` (IPv4) and
//!   `::/0` (IPv6) rows.  Parsed by matching the *addresses*, never the column
//!   headings, so a localised Windows still parses.
//!
//! Every parser is a pure function over the text its platform produces, so all
//! three are unit-tested on every platform from captured output.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::logger::glog;

/// How long a probe result is trusted before a fresh one is worth taking.
/// A DHCP lease change or a swapped router should be picked up without a
/// restart, but this is not worth re-querying often — the accept path reads the
/// cache, and a stale entry for a few minutes only affects one optional rule.
const CACHE_TTL: Duration = Duration::from_secs(300);

struct Cache {
    addrs: Vec<IpAddr>,
    /// When the last probe *finished*.  `None` = never probed.
    probed_at: Option<Instant>,
    /// A probe thread is in flight; don't start a second one.
    in_flight: bool,
}

fn cache() -> &'static Mutex<Cache> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(Cache {
            addrs: Vec::new(),
            probed_at: None,
            in_flight: false,
        })
    })
}

/// Clears a cache's `in_flight` when dropped -- on the probe's way out however
/// it leaves, a panic included.  The flag was cleared by a line at the end of
/// the probe, so a probe that panicked before it (a thread that could not be
/// made in [`run_within`], say) left it set, and no later probe could start:
/// the `.1` fallback for the life of the process, with nothing to say why.
struct InFlight(&'static Mutex<Cache>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).in_flight = false;
    }
}

/// The router addresses last detected, or empty if we don't know (yet, or at
/// all on this host).  Never blocks and never runs a command: this is what the
/// connection path calls.
///
/// Reading also *triggers* a background refresh when the cached answer has gone
/// stale, so a long-running gateway follows a network that changes under it
/// without anyone restarting anything.
pub(crate) fn cached_addrs() -> Vec<IpAddr> {
    let (addrs, stale) = {
        let guard = cache().lock().unwrap_or_else(|e| e.into_inner());
        let stale = match guard.probed_at {
            None => true,
            Some(t) => t.elapsed() > CACHE_TTL,
        };
        (guard.addrs.clone(), stale && !guard.in_flight)
    };
    if stale {
        probe_in_background();
    }
    addrs
}

/// Start a probe on a background thread unless one is already running.  Called
/// at startup and whenever the cached answer ages out.
pub(crate) fn probe_in_background() {
    {
        let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
        if guard.in_flight {
            return;
        }
        guard.in_flight = true;
    }
    // A detached thread: nothing waits on this, and the worst case of it dying
    // is that the cache keeps its previous value (or stays empty, which is the
    // documented fallback).
    //
    // Built, not `thread::spawn`, which panics when a thread cannot be made --
    // on the connection-accept path, and with `in_flight` left set so that no
    // later probe could ever start.  A failure here is the fallback instead.
    let spawned = std::thread::Builder::new().name("router-probe".into()).spawn(|| {
        // First, so it is dropped last -- after the cache lock below.
        let _in_flight = InFlight(cache());
        let found = detect();
        let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
        let changed = guard.addrs != found;
        guard.addrs = found;
        guard.probed_at = Some(Instant::now());
        let addrs = guard.addrs.clone();
        drop(guard);
        if changed {
            if addrs.is_empty() {
                glog!(
                    "Router address: could not be determined on this host; the \
                     \"block connections from the router\" setting falls back to the \
                     x.x.x.1 rule."
                );
            } else {
                glog!("Router address: {}", join(&addrs));
            }
        }
    });
    if let Err(e) = spawned {
        cache().lock().unwrap_or_else(|e| e.into_inner()).in_flight = false;
        glog!("Router address: could not start the probe ({e}); using the x.x.x.1 rule");
    }
}

/// Human-readable form of the detected router(s) for the config UIs: the
/// address, or the fallback rule's name when we don't know.  Never blocks.
pub(crate) fn describe() -> String {
    describe_addrs(&cached_addrs())
}

/// [`describe`] for a given answer.  The IPv4 rule falls back to `x.x.x.1`
/// whenever no IPv4 router is known -- including when an IPv6 one is -- so an
/// IPv6-only answer names the fallback too, or every surface said the router
/// was `fe80::1` while `.1` hosts were the ones being refused.
fn describe_addrs(addrs: &[IpAddr]) -> String {
    if addrs.is_empty() {
        "x.x.x.1".to_string()
    } else if !addrs.iter().any(IpAddr::is_ipv4) {
        format!("x.x.x.1, {}", join(addrs))
    } else {
        join(addrs)
    }
}

fn join(addrs: &[IpAddr]) -> String {
    addrs
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Is `ip` one of this machine's routers?  With no detected address this
/// returns `false` and the caller applies its own fallback.
pub(crate) fn is_router(ip: IpAddr, routers: &[IpAddr]) -> bool {
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    routers.contains(&normalized)
}

// ── Detection ──────────────────────────────────────────────────

/// Ask the OS for the default route's next hop(s).  Returns an empty vec when
/// the platform can't tell us — the caller falls back to the `.1` rule.
fn detect() -> Vec<IpAddr> {
    let mut out = detect_platform();
    // A host with two default routes (two interfaces) legitimately has two
    // routers; dedupe but keep both.
    out.sort();
    out.dedup();
    out
}

#[cfg(target_os = "linux")]
fn detect_platform() -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
        out.extend(parse_proc_net_route(&text).into_iter().map(IpAddr::V4));
    }
    if let Ok(text) = std::fs::read_to_string("/proc/net/ipv6_route") {
        out.extend(parse_proc_net_ipv6_route(&text).into_iter().map(IpAddr::V6));
    }
    out
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn detect_platform() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for args in [
        ["-n", "get", "default"].as_slice(),
        ["-n", "get", "-inet6", "default"].as_slice(),
    ] {
        if let Some(text) = run("route", args) {
            out.extend(parse_bsd_route_get(&text));
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn detect_platform() -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Some(text) = run("route", &["print", "-4"]) {
        out.extend(parse_windows_route_print_v4(&text).into_iter().map(IpAddr::V4));
    }
    if let Some(text) = run("route", &["print", "-6"]) {
        out.extend(parse_windows_route_print_v6(&text).into_iter().map(IpAddr::V6));
    }
    out
}

/// Platforms we don't have a reader for: say so honestly rather than guess.
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "windows"
)))]
fn detect_platform() -> Vec<IpAddr> {
    Vec::new()
}

/// How long `route` may take to answer before the probe gives up on it.
///
/// A routing-table query answers in milliseconds; one that has not answered in
/// five seconds is not going to say anything worth waiting for. Measured
/// against nothing more than that -- the number only has to be far above a
/// healthy answer and far below "for ever".
#[cfg_attr(target_os = "linux", allow(dead_code))]
const ROUTE_TIMEOUT: Duration = Duration::from_secs(5);

/// Run a system command and return its stdout, or `None` if it can't be run,
/// fails, or does not answer within [`ROUTE_TIMEOUT`].  Only ever called from
/// the probe thread.  No shell is involved (the program and arguments are
/// passed directly, and both are compile-time constants here), so there is
/// nothing for an environment or a filename to inject into.
#[cfg(not(target_os = "linux"))]
fn run(program: &str, args: &[&str]) -> Option<String> {
    run_within(program, args, ROUTE_TIMEOUT)
}

/// [`run`] with the budget injected, so the timeout is tested in milliseconds
/// rather than by sitting through the real one (the shape of `power.rs`'s
/// `*_within`).
///
/// **Bounded because an unbounded one never refills the cache.** `output()`
/// waits as long as the child does, and `route` can hang -- a wedged
/// `routed`/`configd`, a resolver stall on a build that ignores `-n`, a
/// security product holding the process. The probe thread then never returns,
/// `in_flight` stays set, and [`probe_in_background`] refuses every later
/// probe: the router address is never learned, and the `.1` fallback stays in
/// force for the life of the process with nothing in the log to say why.
///
/// On expiry the child is **killed and reaped**, not abandoned: an abandoned
/// one is a process per stale-cache refresh, every five minutes, for ever.
/// stdout is drained on its own thread while we wait, because a child that
/// fills the pipe blocks on the write and would read as a hang. That thread is
/// detached rather than joined on the timeout path, since a grandchild holding
/// the pipe open could keep it reading after the kill.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn run_within(program: &str, args: &[&str], budget: Duration) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    // Built, not `thread::spawn`, which panics when a thread cannot be made --
    // here inside the probe, after the child is running.  On failure the
    // child is stopped and reaped, and the probe gets no answer.
    let reader = std::thread::Builder::new().name("router-route-read".into()).spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    if reader.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let deadline = Instant::now() + budget;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            // Out of time, or the wait itself failed: either way nothing we
            // could read now is trustworthy.
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                glog!(
                    "Router address: `{program} {}` did not answer in {}s and was stopped.",
                    args.join(" "),
                    budget.as_secs()
                );
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    // The child has exited, so its end of the pipe is closed and the reader
    // finishes promptly -- bounded anyway, for the grandchild case above.
    let out = rx.recv_timeout(budget).ok()?;
    // Route tables are ASCII; anything else is a sign we're not reading what we
    // think we are, so lossy conversion is fine and cannot panic.
    Some(String::from_utf8_lossy(&out).into_owned())
}

// ── Parsers (pure, and tested on every platform) ───────────────

/// `/proc/net/route`: whitespace-separated columns, one header line, then one
/// row per route.  A default route has Destination `00000000` **and Mask
/// `00000000`**; its Gateway column is the next hop as **little-endian** hex
/// (`0101A8C0` = 192.168.1.1).  A `0` gateway means an on-link route with no
/// next hop — not a router.
///
/// **The mask is not optional, and leaving it out was a real defect.**  A
/// destination of `0.0.0.0` with a mask of `128.0.0.0` is `0.0.0.0/1` — the
/// route essentially every full-tunnel VPN installs (OpenVPN's
/// `redirect-gateway`, WireGuard, a Tailscale exit node) to override the
/// default without deleting it.  Matching on the destination alone accepts it
/// as the default route, and the damage is worse than a wrong label on a
/// screen: `reject_insecure_ipv4` keys its `.1` fallback on whether *this
/// family's* router is known, so a bogus answer switches the fallback off and
/// **admits the real router** — the setting silently becoming weaker, which is
/// the one thing the comment there promises cannot happen.
///
/// Both sibling parsers already got this right and are why it was found:
/// `parse_proc_net_ipv6_route` rejects a non-zero `dest_len`, and
/// `parse_windows_route_print_v4` requires its netmask column to be `0.0.0.0`.
/// One rule in three places, disagreeing in one.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_route(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
        if cols.len() < 8 {
            continue;
        }
        let (dest, gw, mask) = (cols[1], cols[2], cols[7]);
        if !dest.eq_ignore_ascii_case("00000000") {
            continue;
        }
        if !mask.eq_ignore_ascii_case("00000000") {
            continue; // a /1 or narrower that merely starts at 0.0.0.0
        }
        let Ok(raw) = u32::from_str_radix(gw, 16) else {
            continue;
        };
        if raw == 0 {
            continue;
        }
        // Stored little-endian: the first hex pair is the LAST octet.
        out.push(Ipv4Addr::from(raw.swap_bytes()));
    }
    out
}

/// `/proc/net/ipv6_route`: destination (32 hex chars), destination prefix
/// length (hex), source, source prefix length, then the next hop as 32 hex
/// chars.  The default route is the all-zero destination with prefix length 0;
/// an all-zero next hop is on-link, not a router.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_ipv6_route(text: &str) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let (dest, dest_len, next_hop) = (cols[0], cols[1], cols[4]);
        if dest.len() != 32 || next_hop.len() != 32 {
            continue;
        }
        if dest.bytes().any(|b| b != b'0') {
            continue; // not the default destination
        }
        if u32::from_str_radix(dest_len, 16).unwrap_or(u32::MAX) != 0 {
            continue; // not a /0
        }
        if next_hop.bytes().all(|b| b == b'0') {
            continue; // on-link
        }
        if let Some(addr) = hex32_to_ipv6(next_hop) {
            out.push(addr);
        }
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hex32_to_ipv6(hex: &str) -> Option<Ipv6Addr> {
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
}

/// `route -n get [-inet6] default` on macOS/BSD prints an indented
/// `key: value` block; the next hop is the `gateway:` line.  A default route
/// that is on-link has no gateway line at all, and a `gateway:` naming an
/// interface (`en0`) rather than an address simply won't parse — both are
/// skipped.
#[cfg_attr(target_os = "linux", allow(dead_code))]
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn parse_bsd_route_get(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("gateway:") else {
            continue;
        };
        let value = rest.trim();
        // macOS appends a zone to link-local addresses (fe80::1%en0); the zone
        // is not part of the address we compare peers against.
        let value = value.split('%').next().unwrap_or(value);
        if let Ok(ip) = value.parse::<IpAddr>() {
            out.push(ip);
        }
    }
    out
}

/// Windows `route print -4`.  The IPv4 default route is the row whose
/// destination and netmask are both `0.0.0.0`; the third column is the next
/// hop, or the literal `On-link`.  Matching on those addresses rather than on
/// the column headings is what makes this work on a non-English Windows.
///
/// Five columns or more: an active route has an interface and a metric.  The
/// "Persistent Routes" section below it has four (no interface), and a
/// persistent default that is not active is not this machine's router.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_windows_route_print_v4(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 || cols[0] != "0.0.0.0" || cols[1] != "0.0.0.0" {
            continue;
        }
        if let Ok(ip) = cols[2].parse::<Ipv4Addr>() {
            out.push(ip);
        }
    }
    out
}

/// Windows `route print -6`.  Rows are `If Metric Destination Gateway`; the
/// default route's destination is `::/0`.  The gateway is the token after it,
/// which is an address or the literal `On-link`.
///
/// **Active routes only.**  A "Persistent Routes" section follows them, and
/// a persistent default that is not active is not this machine's router (as
/// for IPv4).  Its heading is translated, so the section is found by shape:
/// the active rows end at the first `====` line after a route row.  Measured
/// on Windows 10 (`WIN10_ROUTE_V6` in the tests); an IPv6 table is never
/// empty -- `::1/128` and `ff00::/8` are always there -- so a route row
/// always comes first.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_windows_route_print_v6(text: &str) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    let mut seen_route = false;
    for line in text.lines() {
        let t = line.trim();
        if !t.is_empty() && t.bytes().all(|b| b == b'=') {
            if seen_route {
                break;
            }
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        // A route row: interface index and metric, then the destination.
        if cols.len() < 3 || cols[0].parse::<u32>().is_err() || cols[1].parse::<u32>().is_err() {
            continue;
        }
        seen_route = true;
        if cols[2] != "::/0" {
            continue;
        }
        let Some(gw) = cols.get(3) else { continue };
        let gw = gw.split('%').next().unwrap_or(gw);
        if let Ok(ip) = gw.parse::<Ipv6Addr>() {
            out.push(ip);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Captured from a real Debian host (`cat /proc/net/route`).
    const PROC_NET_ROUTE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";

    #[test]
    fn test_parse_proc_net_route_takes_the_default_routes_next_hop() {
        // 0101A8C0 is little-endian for 192.168.1.1.
        assert_eq!(
            parse_proc_net_route(PROC_NET_ROUTE),
            vec![Ipv4Addr::new(192, 168, 1, 1)]
        );
    }

    #[test]
    fn test_parse_proc_net_route_ignores_on_link_and_junk() {
        // A default route with no next hop is on-link, not a router.  The rows
        // here carry all eleven columns the kernel actually writes, because
        // the parser reads the Mask at index 7 -- a four-column fixture would
        // be rejected for its length and the test would pass without ever
        // reaching the rule it names.
        let on_link = "Iface\tDestination\tGateway\n\
                       ppp0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert!(parse_proc_net_route(on_link).is_empty());
        // Header only, empty file, and a truncated row must all be survivable.
        assert!(parse_proc_net_route("Iface\tDestination\tGateway\n").is_empty());
        assert!(parse_proc_net_route("").is_empty());
        assert!(parse_proc_net_route("Iface\nnonsense\n").is_empty());
        // A default route whose gateway is not hex: full length, so it reaches
        // the gateway parse rather than the column-count guard.
        let junk = "Iface\tDestination\tGateway\n\
                    eth0\t00000000\tZZZZZZZZ\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert!(parse_proc_net_route(junk).is_empty());
        // A row the kernel would never write, cut short before the Mask: with
        // no mask to read there is no way to tell a default route from a /1,
        // so it is refused rather than guessed at.
        assert!(parse_proc_net_route("Iface Dest GW\neth0\t00000000\t0101A8C0\t0003\n").is_empty());
    }

    #[test]
    fn test_parse_proc_net_route_handles_two_default_routes() {
        let two = "Iface\tDestination\tGateway\n\
                   eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                   wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n";
        assert_eq!(
            parse_proc_net_route(two),
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 254)]
        );
    }

    /// **A VPN's `0.0.0.0/1` is not the default route**, and taking it for one
    /// makes the gateway's own setting weaker rather than merely mislabelled.
    ///
    /// Full-tunnel VPNs (OpenVPN `redirect-gateway`, WireGuard, a Tailscale
    /// exit node) install `0.0.0.0/1` and `128.0.0.0/1` to override the
    /// default without deleting it.  Both have Destination `00000000` or
    /// `00000080`; only the Mask tells them apart.
    ///
    /// The consequence is the reason this is a test and not a tidy-up:
    /// `reject_insecure_ipv4` keys its `*.*.*.1` fallback on whether this
    /// family's router is known, so one bogus address switches the fallback
    /// off and lets the **real** router through.
    #[test]
    fn test_a_vpn_half_default_route_is_not_the_default_route() {
        // A host whose only 0.0.0.0/… route is a VPN's /1.
        let vpn_only = "Iface\tDestination\tGateway\n\
                        tun0\t00000000\t0200000A\t0003\t0\t0\t0\t00000080\t0\t0\t0\n";
        assert!(
            parse_proc_net_route(vpn_only).is_empty(),
            "a /1 was taken for the default route",
        );
        // And the real default still wins when both are present, with the /1
        // and the matching 128.0.0.0/1 both refused.
        let both = "Iface\tDestination\tGateway\n\
                    tun0\t00000000\t0200000A\t0003\t0\t0\t0\t00000080\t0\t0\t0\n\
                    tun0\t00000080\t0200000A\t0003\t0\t0\t0\t00000080\t0\t0\t0\n\
                    eth0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n";
        assert_eq!(
            parse_proc_net_route(both),
            vec![Ipv4Addr::new(192, 168, 1, 1)],
            "the VPN next hop was reported as this network's router",
        );
        // The IPv6 sibling already refused the same shape; pinned here so the
        // two cannot drift apart again.
        let v6_half = "\
00000000000000000000000000000000 01 00000000000000000000000000000000 00 fe800000000000000000000000000099 00000400 00000000 00000000 00000003 tun0
";
        assert!(parse_proc_net_ipv6_route(v6_half).is_empty(), "::/1 was taken for the default route");
    }

    #[test]
    fn test_parse_proc_net_ipv6_route_takes_the_default_next_hop() {
        let text = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000000 00000000 00000003 eth0
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000001 00000001 eth0
";
        assert_eq!(
            parse_proc_net_ipv6_route(text),
            vec!["fe80::1".parse::<Ipv6Addr>().unwrap()]
        );
    }

    #[test]
    fn test_parse_proc_net_ipv6_route_skips_on_link_default() {
        let text = "00000000000000000000000000000000 00 \
                    00000000000000000000000000000000 00 \
                    00000000000000000000000000000000 00000400 00000000 00000000 00000003 eth0\n";
        assert!(parse_proc_net_ipv6_route(text).is_empty());
        assert!(parse_proc_net_ipv6_route("").is_empty());
        assert!(parse_proc_net_ipv6_route("short line\n").is_empty());
    }

    // Captured from macOS 14 (`route -n get default`).
    const BSD_ROUTE_GET: &str = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.254
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";

    #[test]
    fn test_parse_bsd_route_get() {
        assert_eq!(
            parse_bsd_route_get(BSD_ROUTE_GET),
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 254))]
        );
    }

    #[test]
    fn test_parse_bsd_route_get_strips_the_ipv6_zone() {
        let text = "   route to: default\n    gateway: fe80::1%en0\n  interface: en0\n";
        assert_eq!(
            parse_bsd_route_get(text),
            vec![IpAddr::V6("fe80::1".parse().unwrap())]
        );
    }

    #[test]
    fn test_parse_bsd_route_get_ignores_an_interface_gateway_and_no_route() {
        // A point-to-point default route names an interface, not an address.
        assert!(parse_bsd_route_get("    gateway: utun3\n").is_empty());
        // `route: writing to routing socket: not in table` — no gateway line.
        assert!(parse_bsd_route_get("route: not in table\n").is_empty());
        assert!(parse_bsd_route_get("").is_empty());
    }

    // Captured from Windows 11 (`route print -4`), including the On-link rows
    // that must not be mistaken for a next hop.
    const WIN_ROUTE_V4: &str = "\
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.50     25
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
      192.168.1.0    255.255.255.0         On-link      192.168.1.50    281
===========================================================================
";

    #[test]
    fn test_parse_windows_route_print_v4() {
        assert_eq!(
            parse_windows_route_print_v4(WIN_ROUTE_V4),
            vec![Ipv4Addr::new(192, 168, 1, 1)]
        );
    }

    /// The section after the active routes lists persistent ones, which may
    /// include a default that is not in use: not a router.
    #[test]
    fn test_parse_windows_route_print_v4_ignores_persistent_routes() {
        let text = format!(
            "{WIN_ROUTE_V4}Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
          0.0.0.0          0.0.0.0    192.168.1.254  Default
===========================================================================
"
        );
        assert_eq!(parse_windows_route_print_v4(&text), vec![Ipv4Addr::new(192, 168, 1, 1)]);
    }

    /// An IPv6-only answer still names the IPv4 fallback in force.
    #[test]
    fn test_describe_names_the_ipv4_fallback_beside_an_ipv6_router() {
        let v6: IpAddr = "fe80::1".parse().unwrap();
        let v4: IpAddr = "192.168.1.1".parse().unwrap();
        assert_eq!(describe_addrs(&[]), "x.x.x.1");
        assert_eq!(describe_addrs(&[v6]), "x.x.x.1, fe80::1");
        assert_eq!(describe_addrs(&[v4]), "192.168.1.1");
        assert!(!describe_addrs(&[v4, v6]).contains("x.x.x.1"));
    }

    #[test]
    fn test_parse_windows_route_print_v4_skips_an_on_link_default() {
        let text = "          0.0.0.0          0.0.0.0         On-link      192.168.1.50     25\n";
        assert!(parse_windows_route_print_v4(text).is_empty());
        assert!(parse_windows_route_print_v4("").is_empty());
    }

    /// The parser keys off the addresses, never the column headings, so a
    /// localised Windows must still yield the same answer.
    #[test]
    fn test_parse_windows_route_print_v4_is_locale_independent() {
        let german = "\
===========================================================================
Aktive Routen:
     Netzwerkziel    Netzwerkmaske          Gateway    Schnittstelle Metrik
          0.0.0.0          0.0.0.0      192.168.2.1     192.168.2.20     35
===========================================================================
";
        assert_eq!(
            parse_windows_route_print_v4(german),
            vec![Ipv4Addr::new(192, 168, 2, 1)]
        );
    }

    #[test]
    fn test_parse_windows_route_print_v6() {
        let text = "\
Active Routes:
 If Metric Network Destination      Gateway
  8    281 ::/0                     fe80::1%8
  1    331 ::1/128                  On-link
";
        assert_eq!(
            parse_windows_route_print_v6(text),
            vec!["fe80::1".parse::<Ipv6Addr>().unwrap()]
        );
        assert!(parse_windows_route_print_v6("  1  331 ::1/128  On-link\n").is_empty());
    }

    // Captured from Windows 10 (`route print -6`, 2026-12-13), MAC addresses
    // and the link-local addresses of this host replaced.  Long destinations
    // wrap the gateway onto the next line; `::/0` does not.
    const WIN10_ROUTE_V6: &str = "\
===========================================================================
Interface List
 12...00 11 22 33 44 55 ......Intel(R) 82579LM Gigabit Network Connection
 24...0a 00 27 00 00 18 ......VirtualBox Host-Only Ethernet Adapter
  1...........................Software Loopback Interface 1
===========================================================================

IPv6 Route Table
===========================================================================
Active Routes:
 If Metric Network Destination      Gateway
 12   4121 ::/0                     fe80::daec:5eff:fe30:e12e
  1    331 ::1/128                  On-link
 24    281 fe80::/64                On-link
 12    281 fe80::/64                On-link
 24    281 fe80::1111:2222:3333:4444/128
                                    On-link
  1    331 ff00::/8                 On-link
 12    281 ff00::/8                 On-link
===========================================================================
Persistent Routes:
  None
";

    #[test]
    fn test_parse_windows_route_print_v6_real_output() {
        assert_eq!(
            parse_windows_route_print_v6(WIN10_ROUTE_V6),
            vec!["fe80::daec:5eff:fe30:e12e".parse::<Ipv6Addr>().unwrap()]
        );
    }

    /// A persistent default that is not active is not a router.  The rows
    /// under a persistent heading are written in the active rows' shape here:
    /// the section is cut off by the `====` line before it, whatever its rows
    /// look like.
    #[test]
    fn test_parse_windows_route_print_v6_ignores_persistent_routes() {
        let text = WIN10_ROUTE_V6.replace(
            "Persistent Routes:\n  None\n",
            "Persistent Routes:\n If Metric Network Destination      Gateway\n  0 4294967295 ::/0                     fe80::99\n===========================================================================\n",
        );
        assert_eq!(
            parse_windows_route_print_v6(&text),
            vec!["fe80::daec:5eff:fe30:e12e".parse::<Ipv6Addr>().unwrap()]
        );
        // Translated headings change nothing.
        let german = text.replace("Active Routes:", "Aktive Routen:").replace("Persistent Routes:", "St\u{e4}ndige Routen:");
        assert_eq!(parse_windows_route_print_v6(&german).len(), 1);
    }

    #[test]
    fn test_is_router_matches_exactly_and_through_v4_mapping() {
        let routers = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 254))];
        assert!(is_router("192.168.1.254".parse().unwrap(), &routers));
        // The same address arriving on a dual-stack socket as ::ffff:a.b.c.d.
        assert!(is_router("::ffff:192.168.1.254".parse().unwrap(), &routers));
        // The old assumption is just another host once the real router is known.
        assert!(!is_router("192.168.1.1".parse().unwrap(), &routers));
        // With nothing detected, nothing matches — the caller falls back.
        assert!(!is_router("192.168.1.254".parse().unwrap(), &[]));
    }

    #[test]
    fn test_describe_falls_back_to_the_rule_name() {
        assert_eq!(join(&[]), "");
        let two = vec![
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V6("fe80::1".parse().unwrap()),
        ];
        assert_eq!(join(&two), "192.168.1.1, fe80::1");
    }

    /// **A command that never answers is stopped, and the probe returns.**
    /// Without the bound the probe thread waited on `route` for ever, its
    /// `in_flight` flag was never cleared, and no later probe could start --
    /// so the router was never learned and the `.1` fallback was permanent.
    /// Exercised through `sleep` because it exists on every Unix this runs
    /// on; the real call site is macOS/BSD and Windows only.
    #[cfg(unix)]
    #[test]
    fn test_a_command_that_never_answers_is_stopped() {
        let started = Instant::now();
        let got = run_within("sleep", &["30"], Duration::from_millis(200));
        assert_eq!(got, None, "a hung command produced an answer");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the probe waited {:?} on a hung command",
            started.elapsed()
        );
        // Positive control: a command that answers in time is read.
        assert_eq!(
            run_within("echo", &["gateway: 192.168.1.254"], Duration::from_secs(10)).as_deref(),
            Some("gateway: 192.168.1.254\n")
        );
        // And a failing one is still refused, so a parser never sees an error.
        assert_eq!(run_within("false", &[], Duration::from_secs(10)), None);
    }

    /// **A probe that panics still lets the next one start.**  `in_flight` is
    /// cleared by a drop guard, so a panic anywhere in the probe -- a thread
    /// that could not be made, say -- clears it on the way out.  A private cache,
    /// so a real probe started by another test cannot race this one.
    #[test]
    fn test_a_probe_that_panics_clears_in_flight() {
        let mine: &'static Mutex<Cache> = Box::leak(Box::new(Mutex::new(Cache {
            addrs: Vec::new(),
            probed_at: None,
            in_flight: true,
        })));
        let r = std::thread::spawn(move || {
            let _in_flight = InFlight(mine);
            panic!("the probe died");
        })
        .join();
        assert!(r.is_err());
        assert!(!mine.lock().unwrap_or_else(|e| e.into_inner()).in_flight, "in_flight left set");
        // And the real probe holds one from its first line.
        let src = include_str!("router.rs").replace("\r\n", "\n");
        let probe = &src[src.find("pub(crate) fn probe_in_background()").expect("probe")..];
        let closure = &probe[probe.find(".spawn(|| {").expect("the probe thread")..];
        assert!(
            closure[".spawn(|| {".len()..].trim_start().starts_with("// First, so it is dropped last -- after the cache lock below.\n        let _in_flight = InFlight(cache());"),
            "the probe does not take the guard first"
        );
        assert!(!closure[..closure.find("\n    });").unwrap()].contains("in_flight = false"), "a second clear in the probe");
    }

    /// The real probe must be safe to call anywhere: it may find nothing (a
    /// container with no default route, an unsupported platform), but it must
    /// not panic, and it must not block the caller.
    #[test]
    fn test_detect_finds_the_router_and_returns_sorted_unique() {
        let found = detect();
        let mut sorted = found.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(found, sorted, "detect() must return sorted, deduped output");
        // Where the kernel lists an IPv4 default route through a router, it
        // is found: an empty answer would pass everything above.
        #[cfg(target_os = "linux")]
        if let Ok(table) = std::fs::read_to_string("/proc/net/route") {
            let default = table.lines().skip(1).any(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.get(1) == Some(&"00000000") && f.get(2).is_some_and(|g| *g != "00000000")
            });
            assert!(!default || found.iter().any(|a| a.is_ipv4()), "no router found in:\n{table}");
        }
    }
}
