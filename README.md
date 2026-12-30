<div align="center">

<img src="assets/icon.png" alt="Spyglass icon" width="128" height="128" />

# Spyglass

**Native passive macOS network recorder and inspector — zero network blocking, built for humans and AI agents.**

[![macOS 14+](https://img.shields.io/badge/macOS-14%2B-0f172a?style=flat-square&logo=apple)](https://github.com/gitsoufiane/spyglass)
[![Swift 6](https://img.shields.io/badge/Swift-6-f05138?style=flat-square&logo=swift&logoColor=white)](https://github.com/gitsoufiane/spyglass)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-10b981?style=flat-square)](Package.swift)
[![License: MIT](https://img.shields.io/badge/license-MIT-3b82f6?style=flat-square)](LICENSE)

</div>

---

Spyglass records every incoming and outgoing network connection made by every app and macOS system service using Apple's built-in kernel packet tap (`pktap,all`) over `libpcap` and Berkeley Packet Filter (BPF) ring buffers.

Because capture is completely passive and out-of-band in the kernel, Spyglass **never sits inline, never adds latency, and never breaks certificate-pinned apps, VPNs, or Apple system daemons** — even if the recorder stops or crashes.

## Why Spyglass?

| Capability | **Spyglass** | MITM Proxy (Proxyman / mitmproxy) | `tcpdump` / Wireshark |
|---|---|---|---|
| **Zero network blocking / latency** | Yes (passive kernel copy) | No (inline proxy) | Yes |
| **Captures every app & system service** | Yes (`pktap,all`) | Proxy-aware HTTP/HTTPS only | Raw packets only |
| **App + Effective App + Parent PID** | Yes (`proc_pidpath` + `ppid`) | Partial | Manual |
| **TLS SNI, ALPN & QUIC HTTP/3 SNI** | Yes (passive RFC 9001) | Yes | Wireshark only |
| **Live SQLite + JSONL for AI agents** | Yes (`~/.spyglass/`) | No | No |
| **Native SwiftUI desktop app + CLI** | Yes | GUI only / TUI only | Qt / CLI |
| **Decrypts HTTPS request bodies** | No (by design) | Yes (requires trusted CA) | Only with `SSLKEYLOGFILE` |

## Architecture

```mermaid
flowchart LR
    K["macOS Kernel\npktap,all · 16 MB BPF Ring"] --> C["Spyglass Capture Engine\n5-tuple dedup · Parent PID · DNS/TLS/QUIC/HTTP"]
    C --> DB["~/.spyglass/spyglass.sqlite\nSQLite WAL (batched writes)"]
    C --> JL["~/.spyglass/events.jsonl\nStreaming NDJSON (50 MB rotation)"]
    C --> SM["~/.spyglass/summary.json\nLive security & traffic snapshot"]
    DB --> UI["Spyglass.app\nNative SwiftUI Inspector"]
    DB --> CLI["spyglass CLI\nstatus · audit · sql · flows · inspect"]
    SM --> AI["AI Coding Agents\nPi · Claude Code · Codex · Cursor"]
    JL --> AI
    CLI --> AI
```

## Install

### Homebrew (Recommended)

```bash
brew tap gitsoufiane/spyglass https://github.com/gitsoufiane/spyglass
brew install gitsoufiane/spyglass/spyglass
```

Optional — link `Spyglass.app` into `/Applications` for Spotlight and install the Pi coding-agent skill:

```bash
ln -sf /opt/homebrew/opt/spyglass/Spyglass.app /Applications/Spyglass.app
spyglass skill install
```

### Build from Source

Requires macOS 14+ (Sonoma or newer) and Xcode 15+. Zero external Swift packages.

```bash
git clone https://github.com/gitsoufiane/spyglass.git
cd spyglass
./scripts/build-app.sh
./scripts/install-cli.sh
```

## Quick Start

1. **Start passive capture** (requires `sudo` for macOS `pktap,all` kernel tap):
   ```bash
   sudo spyglass record
   ```
   Or launch the desktop app and click **Start Capture…** in the sidebar:
   ```bash
   spyglass ui
   ```

2. **Inspect traffic in the native macOS app (`Spyglass.app`):**
   - **Traffic:** Clean 6-column table with real macOS app icons, direction arrows (`↑`/`↓`/`⇅`), protocol pills, live throughput & Swift Charts sparkline, and a slide-in detail inspector.
   - **Events:** Live stream of DNS queries/answers, TLS handshakes, QUIC Initials, and HTTP requests/responses (with **Copy as cURL**).
   - **Apps & Domains:** Ranked analytics across every app and domain, with automatic **PID churn** highlights (`>= 5` PIDs) to spot background retry loops instantly.
   - **Skill & Setup…:** Built-in 1-click Pi skill installer and copyable agent setup/audit prompts.

3. **Run a 1-command security & privacy audit from the terminal:**
   ```bash
   spyglass audit
   ```

## What Spyglass Captures

- **Every app and system service:** Process name, PID, delegated effective app (for example `Safari` behind `nsurlsessiond` or `mDNSResponder`), executable binary path (`proc_pidpath`), and parent process lineage (`parent_pid` / `parent_process` via `PROC_PIDT_SHORTBSDINFO`).
- **All directions & interfaces:** Incoming and outgoing IPv4, IPv6, TCP, UDP, ICMP, and ICMPv6 across Wi-Fi (`en0`), loopback (`lo0`), VPN tunnels (`utun*`), Ethernet, and Apple Continuity (`awdl0`).
- **5-tuple kernel deduplication:** Trailing `kernel` / `kernel_task` TCP FIN/ACK/RST packets merge into the owning app's flow instead of cluttering logs.
- **Protocol inspection:**
  - **DNS & mDNS:** Queries and answers (`A`, `AAAA`, `CNAME`, `PTR`, `MX`, `TXT`, `SRV`, `HTTPS`) with automatic IP-to-domain correlation.
  - **TLS ClientHello:** Server Name Indication (SNI) hostname, TLS version (1.2 / 1.3), ALPN (`h2`, `http/1.1`), and cipher suite count.
  - **QUIC / HTTP3:** Passive RFC 9001 v1/v2 Initial packet decryption using Apple `CryptoKit` + public salts to extract real SNI hostnames and `h3` ALPN.
  - **Plaintext HTTP/1.x:** Method, path, status, headers, body preview, and **Copy as cURL**.
  - **Code Signing (`audit`):** Native Apple `Security.framework` verification (`signed`, `valid`, `signingIdentifier`, `teamIdentifier`, `isAdHoc`, `isApple`).
- **Wireshark export:** Pass `--pcapng capture.pcapng` to `sudo spyglass record` to also write native Apple PCAPNG files with per-packet process information blocks.

## Autonomous AI Agent Integration

Reading logs and querying `spyglass` never require root (file ownership is automatically aligned to the invoking user even when `sudo spyglass record` runs).

### Agent-Accessible Log Files (`~/.spyglass/`)

`~/.spyglass` is a short, space-free symlink to `~/Library/Application Support/Spyglass`:

| File | Purpose |
|---|---|
| `~/.spyglass/summary.json` | Auto-updated JSON snapshot (totals, inbound/outbound counts, top apps/domains, high-churn apps, non-system binaries, external incoming flows) |
| `~/.spyglass/events.jsonl` | Streaming JSON Lines (1 JSON object per event; rotates at 50 MB to `events.1.jsonl`) |
| `~/.spyglass/spyglass.sqlite` | Full SQLite WAL database (`flows`, `events`, `capture_stats` tables) |

### CLI Reference

Pass `--json` to any query command for structured machine-readable output (and JSON error objects on failure).

| Command | What it does |
|---|---|
| `sudo spyglass record [opts]` | Start passive `pktap,all` capture (`--duration`, `--pcapng`, `--buffer-mb`, `--quiet`) |
| `spyglass status --json` | Recorder health, packet/drop counts, DB size, interfaces, and `~/.spyglass/` paths |
| `spyglass audit --json` | Security audit: code signing, non-system binaries, PID churn, trackers, plaintext HTTP, incoming flows, high uploads |
| `spyglass report --json` | Generate full traffic & security snapshot and refresh `~/.spyglass/summary.json` |
| `spyglass schema --json` | Print exact SQLite tables and columns |
| `spyglass sql "<SELECT>" --json` | Run a strictly read-only SQL query (blocks writes and multi-statements) |
| `spyglass flows [filters]` | Filter flows (`--app`, `--domain`, `--dir in\|out`, `--proto`, `--iface`, `--since-min`, `--hide-kernel`, `--hide-loopback`, `--sort bytes\|out\|in\|packets`, `--search`) |
| `spyglass events [filters]` | Filter events (`--kind dns_query\|dns_response\|tls_hello\|quic_initial\|http_request\|http_response\|flow_start`) |
| `spyglass inspect <flow-id>` | Full process lineage, binary path, traffic counters, and decoded L7 events for one flow |
| `spyglass apps --hide-kernel` | Ranked apps with PID count, unique domains, and bytes in/out |
| `spyglass domains` | Ranked domains with app count and bytes in/out |
| `spyglass ui` | Open `Spyglass.app` |
| `spyglass skill install` | Install the Spyglass skill to `~/.pi/agent/skills/spyglass/SKILL.md` (`skill print` prints raw Markdown) |
| `spyglass prune --keep-hours 24` | Delete flows and events older than N hours |
| `spyglass doctor` | Check privileges, `/dev/bpf0` access, and database paths |

### Prompt to Give Any AI Agent

You can also click **Skill & Setup…** inside `Spyglass.app` to install the Pi skill or copy this prompt directly:

```text
Install Spyglass on this Mac and add its skill so you can inspect and audit all network traffic autonomously:

1. Install Spyglass via Homebrew (skip if `which spyglass` already works):
   brew tap gitsoufiane/spyglass https://github.com/gitsoufiane/spyglass
   brew install gitsoufiane/spyglass/spyglass

2. Install the Spyglass skill:
   spyglass skill install
   (For Pi, this writes ~/.pi/agent/skills/spyglass/SKILL.md; run /reload afterwards. For another agent, run `spyglass skill print` and save it to your skills folder.)

3. Verify autonomous access:
   spyglass status --json
   spyglass audit --json

Logs live at ~/.spyglass/ (summary.json, events.jsonl, spyglass.sqlite) and require no sudo to read.
```

## Privacy, Security & Limits

- **100% local:** Spyglass makes zero outbound network requests and sends zero telemetry.
- **Read-only agent queries:** `spyglass sql`, `status`, `audit`, `report`, `flows`, and `events` open SQLite in `SQLITE_OPEN_READONLY` mode.
- **Root requirement:** Only starting `pktap,all` capture requires `sudo` (macOS XNU requires root to create/attach the kernel `pktap` virtual interface).
- **Encrypted HTTPS bodies:** Passive capture sees domains (DNS, TLS SNI, QUIC SNI), ALPN, timing, byte volumes, and process lineage, but does not decrypt end-to-end encrypted HTTPS URL paths, headers, or payloads.

## Development

```bash
swift test                       # run all unit & integration tests
./scripts/generate-icon.swift    # regenerate assets/icon.png & Resources/AppIcon.icns
./scripts/build-app.sh           # build signed dist/Spyglass.app & CLI
```

## License

[MIT](LICENSE)
