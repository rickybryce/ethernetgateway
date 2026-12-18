# Ethernet Gateway

Ethernet Gateway puts vintage computers on the network. Plug a Commodore 64,
an Altair 8800 clone, an RC2014 or any machine with an RS-232 serial port into
it, and that machine gets a **Hayes-compatible modem** that can dial telnet BBSes
(or the gateway itself, and from there SSH hosts), a file server it can download from with **XMODEM, YMODEM, ZMODEM,
Kermit or Punter**, and a **CP/M emulator** that runs real `.COM` software. It is
written in Rust and runs on Linux (a Raspberry Pi 4 or later is plenty), macOS
and Windows.

The same gateway answers modern machines too: over telnet and SSH, from a
desktop window, a web page, or an **FTP server** that serves the same folder the
old machines see. PETSCII (Commodore 64), ANSI and ASCII terminals are all
supported, and an optional **master/slave** mode extends one gateway's serial
ports to another over SSH. It is designed for a local network.

![How Ethernet Gateway connects a vintage computer to the network: an RS-232 cable or a USB-to-TTL serial adapter to a Raspberry Pi or PC running the gateway, and from there to telnet BBSes, SSH hosts and other machines](web/gatewayimage.webp)

![Ethernet Gateway](web/screenshot.png)

**[User Manual](https://github.com/rickybryce/ethernetgateway/blob/master/usermanual.pdf)**
&nbsp;&middot;&nbsp;
**[Releases](https://github.com/rickybryce/ethernetgateway/releases)**

Author: Ricky Bryce. Licensed **GPL-3.0-or-later** (see [License](#license)).

> **This README is a quick start and feature overview.** Everything else lives
> at [ethernetgateway.com](http://ethernetgateway.com/index.html) — see
> [Documentation](#documentation).

## What People Use It For

**Getting files onto a vintage computer.** If you have been looking for a way
to transfer files to a CP/M machine or a Commodore 64 without swapping floppies
or SD cards, this is the job it was built for. Put the files in one folder on
the gateway and download them from the old machine over a serial cable or a
telnet connection, with XMODEM-CRC and XMODEM-1K, YMODEM batch, ZMODEM, Kermit
(sliding windows, and an always-on Kermit server) or Punter C1, the C64 BBS
protocol that CCGMS and Novaterm use. On upload the gateway works out which
XMODEM variant the sender is using, and from a PC you can drop files into the
same folder by FTP.

**A modem emulator for retro computers.** Each of two serial ports can act as a
Hayes modem with the usual AT command set, S-registers, stored numbers and
DCD/DTR handling, so terminal software from the 1980s dials `ATDT
bbs.example.com:23` and reaches a telnet BBS the way it once reached a phone
line. It does the job of a WiFi modem or a serial-to-telnet bridge, and a USB
serial adapter on a Raspberry Pi is all the hardware it needs.

**Calling BBSes from a Commodore 64.** ANSI colour, clear-screen and cursor
movement from a remote telnet or SSH host are translated to PETSCII on the way to a C64, and
every screen the gateway draws itself fits 40 columns.

**Running CP/M and booting Altair and Cromemco disks.** The CP/M 2.2 emulator
runs the CP/M programs you give it, such as WordStar, MBASIC, PIP and ASM, on an
emulated Z80 or 8080, with folders or `.dsk` disk images as drives. Booting a disk image goes
further: the machine is emulated down to its disk controller, so CP/M 3, Altair
DOS and Altair Disk Extended BASIC boot from their own disks, and a VDM-1 or
Dazzler display is shown in a web browser.

**A serial console server.** A port set to console mode is a telnet-to-serial
bridge, handy for an RC2014, SC126 or any board with only a serial console. A
Kermit-mode port serves files to a Kermit program on the other end.

**The modern web on an 8-bit screen.** A text-mode web browser (HTTP, HTTPS and
Gopher), current weather anywhere in the world, and AI chat, all sized for a 40-
or 80-column terminal.

## Quick Start

```sh
cargo build --release
./target/release/ethernetgateway
```

On first run the gateway creates a single folder, `ethernetgateway-data`, in the
directory it was launched from, and everything it writes lives there — the
configuration, the log, the SSH host key and the transfer directory. A default
`egateway.conf` is created inside it, and
the desktop GUI opens into a short **setup wizard**. It asks for a login, which
servers to start (telnet, SSH, web, Kermit, FTP), any serial ports, where
transferred files go, whether the machine is standalone or part of a
master/slave pair, and optionally a weather location and a Groq AI key, and
offers to download the ready-made **Add-Ons**. It ends with the commands to connect
with and the inbound ports to open on your firewall. Skip it and the defaults
below apply. It can be re-run later from the GUI's *Server → More…* window.

The telnet server listens on **port 2323** by default (SSH on **2222** when
enabled). Connect from anywhere on your network (open the firewall port first):

```sh
telnet <server-ip> 2323
ssh <user>@<server-ip> -p 2222   # if the SSH interface is enabled
```

### Connecting retro hardware

The gateway also acts as a **modem emulator** over a serial port, so vintage
machines can dial it with standard AT commands:

- **Altairduino PRO** — connect directly and set the modem port to 2SIO2 (A6/A7
  on mine; configure the serial ports with *stop + aux1 up*). Run IMP8, press
  **T** for terminal mode, then `ATDT :2323` — or `ATDT ethernetgateway` for the
  gateway menu. I used a USB-to-RS232 adapter into the 9-pin connector.
- **RC2014 / SC126** and similar — also supported. I use an **FTDI** USB-serial
  lead onto the board's serial header, where a null-modem adapter does not come
  into it at all.
- A **null-modem** adapter (RX and TX crossed) is only a question if you go
  through a true **RS232** module, and whether one is needed depends on how that
  module is wired.

See the [manual](https://github.com/rickybryce/ethernetgateway/blob/master/usermanual.pdf) for wiring, DCD/carrier
options, and the full AT command set.

## Features

- **File transfer** — a range of protocols, covering everything from a 1970s
  8-bit micro to a modern terminal emulator. Auto-detection on upload, a
  protocol prompt on download. Tested against real vintage hardware and against
  the reference implementations its users actually run.
- **Gateway Shell** — a CP/M-inspired `A>` file manager over the transfer
  directory (DIR, TYPE, COPY, MOVE, ERA, REN, MKDIR, …). No Z80 emulation.
- **CP/M 2.2 emulator** — a separate thing from the shell above. It runs real
  `.COM` software you supply (WordStar, MBASIC, PIP, ASM…) on an emulated Z80 or 8080.
  Drives A:–P: are folders under the transfer directory, or mounted **`.dsk`
  disk images**. Ships this project's own CP/M terminal program, plus a virtual
  modem so guest software can dial out. On by default, and bounded: guest file
  access is jailed, a runaway is stopped, and a double-`ESC` always returns to
  `A>` — or leaves the emulator when you are already there.
- **Booting a disk image** — not a mode of the emulator but a third thing. The
  disk gets the whole machine, and its *own* operating system runs. That is how
  it reaches CP/M 3, Altair DOS and Disk Extended BASIC. Period video cards
  (Processor Technology VDM-1, Cromemco Dazzler) are shown in a browser.
- **CP/M printer** — captures what CP/M software sends to `LST:`. It leaves an
  **OpenDocument** (`.odt`) or plain-text file in a `printer` folder inside the
  transfer directory, ready to collect. Serves both the emulator and a booted
  disk, and turns period **overstrike** into real bold and underline.
- **Modem emulator** — Hayes-compatible AT command set on **two physically
  independent serial ports**, each selectable as *Modem*, *Telnet-Serial
  console bridge*, or *always-on Kermit server*.
- **Outbound gateways** — proxy a telnet session to a remote **telnet** or
  **SSH** host (ANSI translated to PETSCII colour and cursor control for a
  Commodore, stripped for ASCII terminals, and the remote's
  window-title sequence dropped wherever the gateway filters, since no
  terminal here has a title bar; TOFU host-key verification for SSH). A single **ESC** goes
  through to the remote, so `vi` and friends work; two in quick succession
  disconnect.
- **Master/slave relay** — extend a slave gateway's serial ports to a master
  over SSH; files always land on the master.
- **FTP server** — serves the transfer directory to standard FTP clients
  (tested with curl and Python's ftplib, in passive and active mode) with the gateway's
  login, lockout and address rules. On a slave, every file operation happens
  on the master. Off by default.
- **Web browser** — text-mode HTTP/HTTPS/Gopher browsing with numbered links,
  forms, and bookmarks. Rendered for 40-column PETSCII up to modern terminals.
  The Gopher client is compliant with RFC 1436, RFC 4266 and Gopher+ (tn3270
  items are connected over plain telnet, without 3270 emulation).
- **Add-Ons** — programs you install for callers to run, like BBS doors: a
  game, a quiz, a front end to another service. Drop a folder with an
  `addon.conf` into `ethernetgateway-data/AddOns/` and it is on the Second
  Menu (`2`, then `A`). The setup wizard can download
  [ready-made ones](https://github.com/rickybryce/ethernetgateway-addons);
  the user manual's Appendix C is the guide to writing your own.
- **AI chat** — Q&A powered by the Groq API (free key required).
- **Weather** — current conditions + 3-day forecast for any city/postal code
  worldwide (Open-Meteo, no key required).
- **Three interfaces to configure it** — an in-session telnet/SSH menu, an
  optional web UI, and a desktop GUI (eframe/egui) with live console output.
- **A port test** — connects to each bound listener at this machine's own
  address and marks any that something local is blocking. On all three
  interfaces, and once at start-up.

## Building from Source

Requires the **Rust toolchain** (rustc 1.92+), a **C toolchain**, `cmake`,
`pkg-config`, and (on Linux) `libudev`. Install Rust from
[rustup.rs](https://rustup.rs), then:

```sh
cargo build --release   # binary at target/release/ethernetgateway
```

Per-distro dependency one-liners (Debian/Fedora/Arch/macOS/Windows) are in
§2.2 of the [manual](https://github.com/rickybryce/ethernetgateway/blob/master/usermanual.pdf).

Pre-built, signed binaries for Linux, macOS, and Windows are on the
[Releases](https://github.com/rickybryce/ethernetgateway/releases) page. Each
ships a SHA-256 checksum and a keyless [Sigstore](https://www.sigstore.dev/)
bundle (`.sigstore.json`), so you can verify a download against its GitHub
Actions build.

### Verifying Releases

In the folder holding the download and its two companion files
(`cosign` v2.5 or newer):

```sh
sha256sum -c FILE.sha256
cosign verify-blob --bundle FILE.sigstore.json \
  --certificate-identity https://github.com/rickybryce/ethernetgateway/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  FILE
```

`sha256sum -c` prints `OK` and cosign prints `Verified OK`. The v1.1.2
`.sha256` files name the file as `dist/FILE`, so for that release compare the
hash `sha256sum FILE` prints with the one in the `.sha256` file instead.

## Starting It Automatically

**From the desktop**, which is how most installations run it: put a
`.desktop` file in `~/.config/autostart/` — the list your desktop's *Startup
Applications* tool edits. A template with the settings that matter is at
[`contrib/desktop/ethernetgateway.desktop`](contrib/desktop/ethernetgateway.desktop).
Started this way it runs as you, so the second menu can restart and shut down
the computer. **Set `Path=`** to the directory you want the data in: everything
the gateway creates lives in `ethernetgateway-data` one level below its working
directory, and a desktop entry without `Path=` leaves that undefined.
The Linux download includes this file and the logo it names,
`ethernetgateway.png`. For the right **taskbar icon**, also copy the edited file to
`~/.local/share/applications/ethernetgateway.desktop`: a Wayland taskbar such as
Raspberry Pi OS's finds the icon through the window's app ID, `ethernetgateway`,
in the applications folders, never the autostart folder. Without that copy the
taskbar shows a generic icon, or another program's.

**As a service**, for a machine with no desktop session to wait for: a hardened
systemd unit is provided at
[`contrib/systemd/ethernetgateway.service`](contrib/systemd/ethernetgateway.service)
(runs as a dedicated unprivileged user, `ProtectSystem=strict`, syscall
filtering, memory cap). Installation and the port-below-1024 capability note are
in §2.3 of the [manual](https://github.com/rickybryce/ethernetgateway/blob/master/usermanual.pdf). Note that
its `NoNewPrivileges=yes` means restart and shutdown cannot work under it, and
the gateway hides those items rather than offering what it cannot do — §5.5.1
of the manual covers the trade.

The server handles **SIGINT / SIGTERM** as a graceful shutdown, notifying
connected sessions first, and **SIGHUP** as a config reload (`systemctl
reload`). A stop always outranks a reload: the two arrive together when a
desktop session ends.

## Configuration

All settings live in `egateway.conf` (auto-created on first run; plain
`key = value`, `#` comments). A fresh install is walked through the essentials
by the **first-run setup wizard** in the desktop GUI (see
[Quick Start](#quick-start)). After that, you can edit everything three ways,
all writing the same file:

- **In-session menu** — press **C** (Configuration) over telnet/SSH.
- **Desktop GUI** — shown on startup when `enable_console = true`; edit
  everything and *Save and Restart*. Set `enable_console = false` for headless.
  On a fresh install it opens into the setup wizard, and *Server → More… → Run
  setup wizard…* brings it back.
- **Web UI** — set `web_enabled = true` (default off), then browse to
  `http://<server-ip>:8080`.

Key settings include the telnet/SSH/web/Kermit listeners and ports, a unified
`username` / `password` (shared by all authenticated interfaces), `transfer_dir`,
the two serial ports (`serial_a_*` / `serial_b_*`), and per-protocol tunables.
**The full annotated key reference is chapter 3 of the
[manual](https://github.com/rickybryce/ethernetgateway/blob/master/usermanual.pdf).**

## Security

**The telnet interface is for local/private networks only.** Telnet transmits
everything — including credentials — in cleartext. Do not expose the telnet port
to the public internet. Use the SSH interface for encrypted access, and treat
even that as a trusted-environment tool.

- **Inbound, security disabled (default):** the telnet listener accepts
  connections only from private, loopback and link-local addresses. To accept
  any source you must set `security_enabled = true` with a strong `username` /
  `password` (still not recommended on public networks — telnet is cleartext).
- **Authentication:** one `username` / `password` pair covers telnet, SSH,
  FTP and the web UI. Three failed logins from an IP trip a shared 5-minute lockout.
  The password is stored as a PBKDF2 hash in `egateway.conf` (a cleartext one
  from an older release is rewritten on the next start, and cannot be read back
  out afterwards); the Groq API key and `slave_master_password` in that file are
  not hashed, so still protect it with file permissions. It's lightweight access
  control, not a security boundary.
- **Outbound (dial-out):** the modem's `ATDT`, the telnet/SSH gateways, and the
  relay's onward-dial connect to whatever host you ask for, with **no**
  internal-address filtering (a modem dials anywhere). The text-mode web browser
  is the exception — it refuses internal addresses (SSRF guard) unless
  `disable_ip_safety` is set.

The master/slave relay lets a trusted slave reach the master's network. Only
enable `master_accept_relays` for slaves you trust at that level. Full details,
including the outbound and relay threat model, are in the
[manual](https://github.com/rickybryce/ethernetgateway/blob/master/usermanual.pdf).

## Documentation

Everything below the quick start is covered in depth online:

- **[User Manual](https://github.com/rickybryce/ethernetgateway/blob/master/usermanual.pdf)** — installation,
  configuration reference, every feature, AT command set + S-registers, telnet
  RFC compliance, and the Gateway Shell command set.
- **[Kermit Reference](http://ethernetgateway.com/kermit.html)** — the full
  Kermit surface (client, server, tunables, and G-subcommands).
- **[CP/M Reference](http://ethernetgateway.com/cpmreference.html)** — the
  emulator: `cpm_emu_*` settings, the CCP built-ins, every virtual-modem port
  profile, the bundled EGT8080 terminal, and BDOS/BIOS coverage.
- **[FTP Reference](http://ethernetgateway.com/ftpreference.html)** — the FTP
  server's settings, commands, client notes, and how a slave serves the
  master's files.

## Disclaimer

This software is provided on an "as is" basis, without warranties of any kind,
express or implied. Use at your own risk. The author is not responsible for any
data loss, security breaches, or damages resulting from the use of this
software. The user is solely responsible for securing their own network,
credentials, and data. Telnet is an inherently insecure protocol — do not use
this software on untrusted networks.

Major portions of this project were developed with the assistance of AI tools,
principally Claude Code (Anthropic) with ChatGPT (OpenAI) alongside it.

## Contributing

Bug reports and patches are welcome — see
[`CONTRIBUTING.md`](CONTRIBUTING.md) for how to build, what the gates are, and
the handful of rules that carry most of the review feedback (chiefly: **don't
run `cargo fmt`**, measure rather than reason about hardware behaviour, and new
functionality comes with tests). Security issues go through
[`SECURITY.md`](SECURITY.md), not the issue tracker.

## License

This project is licensed under the
[GNU General Public License v3.0 or later](https://www.gnu.org/licenses/gpl-3.0.html)
(GPL-3.0-or-later).  The full licence text is in
[`LICENSE`](LICENSE) — a verbatim copy of the GPL, which the licence itself
requires be conveyed with the program.

    Ethernet Gateway
    Copyright (C) 2026 Ricky Bryce

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.

Ethernet Gateway builds on a number of open-source Rust crates. Their copyright
notices and license texts are reproduced in
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md), generated by
[`cargo-about`](https://github.com/EmbarkStudios/cargo-about). All dependencies
are permissive- or GPL-compatible-licensed, enforced in CI by
[`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) against the
allowlist in `deny.toml`.
