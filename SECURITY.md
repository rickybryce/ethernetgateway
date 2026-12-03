# Security Policy

## Supported Versions

Security fixes are applied to the latest released version of
**ethernetgateway**.  Older versions do not receive patches; please
upgrade before reporting.

| Version                | Supported |
|------------------------|-----------|
| Latest release         | ✅         |
| Anything older         | ❌         |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security problems.**

Instead, choose one of:

1. **GitHub Security Advisories (preferred).**  Open a private report
   at
   [github.com/rickybryce/ethernetgateway/security/advisories/new](https://github.com/rickybryce/ethernetgateway/security/advisories/new).
   This keeps the details confidential until a fix is ready.
2. **Email.**  Send a description to `rbryce@nevco.com` with the subject
   line `ethernetgateway security`.  There is no published GPG key at
   present, so for anything sensitive prefer the private advisory above.

Please include:

- A clear description of the issue.
- Steps to reproduce or a proof-of-concept.
- The version and target platform you observed it on.
- Any suggested mitigation or patch, if you have one.

## What to Expect

- **Acknowledgement** within 7 days that the report has been received.
- **Triage** within 14 days with an initial assessment (severity,
  reproducibility, affected versions).
- **Fix timeline** communicated after triage.  Critical issues are
  typically resolved in a patch release within 30 days; lower-severity
  items roll into the next scheduled release.
- **Public disclosure** coordinated with the reporter.  The default is
  to publish a GitHub Security Advisory (with a CVE when appropriate)
  once a fixed version is available, crediting the reporter unless
  they request anonymity.

## Scope

In scope:

- The ethernetgateway binary itself.
- Network surfaces and protocol handling: telnet, SSH, FTP, the web
  configuration UI, the Kermit server, the master/slave relay, the file
  transfer protocols (XMODEM/YMODEM/ZMODEM/Kermit/Punter) and the Hayes AT
  emulator.
- Configuration parsing and on-disk credential storage.
- Build scripts and release artifacts.

Out of scope:

- Vulnerabilities in upstream dependencies — please report those to the
  upstream project.  If the dependency's advisory warrants a patched
  version of ethernetgateway, file it here as "upgrade X to Y" and I'll
  ship a release.
- Attacks that require physical access to the server machine.
- Social-engineering the operator into accepting a bad host key (the
  gateway logs such decisions to support forensic review, but cannot
  prevent them).

## Security Model Snapshot

- **Sensitive files** (`egateway.conf`, `dialup.conf`, `gateway_hosts`,
  `ethernet_ssh_host_key`, `ethernet_gateway_ssh_key`) are written with
  mode `0o600` on Unix.  All of them live in the `ethernetgateway-data`
  folder the gateway creates below its launch directory, so the folder's
  own permissions matter too: one run under `sudo` leaves the whole of it
  owned by root and locks the operator's own account out of it.  Windows users should launch it from a
  per-user folder, where the data folder is created, for equivalent NTFS ACL
  protection.
- **Credentials**: the password is stored as a PBKDF2 hash and checked by
  re-hashing, off the network threads; a legacy cleartext value is compared in
  constant time and rewritten as a hash at the next start.
- **Brute-force lockout** is shared across telnet, SSH, FTP and the web UI:
  3 failed attempts → 5-minute lockout for that IP, across all four.
- **SSH host keys** from remote servers are verified against a local
  TOFU store (`gateway_hosts`).  All trust decisions (first-time
  accept, key update, key reject) are written to the server log.
- **Telnet gateway SB-body** is capped at 8 KiB to prevent a
  malicious remote from exhausting memory.

See [README.md](README.md#security) for the deployment warning and the
[manual](https://github.com/rickybryce/ethernetgateway/blob/master/usermanual.pdf)
for the full RFC footprint.
