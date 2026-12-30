# Spyglass

Native passive macOS network recorder and inspector.

Spyglass uses Apple's built-in kernel packet tap (`pktap,all`) through `libpcap` and Berkeley Packet Filter (BPF) ring buffers. It copies packets out-of-band in the kernel, so it never sits inline, never adds latency, and never blocks or breaks apps, system services, or certificate-pinned connections.

## What It Captures

- Every app and macOS system service (including delegated effective apps such as `Safari` behind `nsurlsessiond`, full executable paths via `proc_pidpath`, and parent process lineage via `PROC_PIDT_SHORTBSDINFO`).
- Incoming and outgoing traffic across all interfaces (`en0`, `lo0`, `utun*`, `awdl0`, bridges).
- IPv4, IPv6, TCP, UDP, ICMP, ICMPv6.
- Protocol inspection:
  - DNS & mDNS queries and answers (with automatic IP-to-domain correlation).
  - TLS ClientHello metadata: Server Name Indication (SNI) hostname, TLS version, Application-Layer Protocol Negotiation (ALPN), cipher suite count.
  - QUIC v1 / v2 Initial SNI and ALPN extraction (RFC 9001).
  - Plaintext HTTP/1.x requests, responses, headers, and body previews.
- Optional native Wireshark-compatible `.pcapng` export with Apple process information blocks (`--pcapng`).

> Passive capture does not decrypt end-to-end encrypted HTTPS headers or bodies.

## Install via Homebrew

```bash
brew tap gitsoufiane/spyglass https://github.com/gitsoufiane/spyglass
brew install gitsoufiane/spyglass/spyglass
```

Optional: link `Spyglass.app` into `/Applications` (or launch anytime with `spyglass ui`), and install the AI agent skill:

```bash
spyglass skill install
spyglass ui
```

## Build from Source

```bash
./scripts/build-app.sh
./scripts/install-cli.sh
```

This builds and links:
- Native macOS app: `dist/Spyglass.app`
- Native CLI on `PATH`: `~/.local/bin/spyglass` -> `dist/Spyglass.app/Contents/MacOS/spyglass`
- Pi agent skill: `~/.pi/agent/skills/spyglass/SKILL.md` (via `spyglass skill install`)

## Usage

Start recording all incoming and outgoing system + app traffic (requires root for `pktap,all`):

```bash
sudo spyglass record
```

Open the native SwiftUI inspector app (reads the live SQLite WAL database concurrently):

```bash
spyglass ui
```

Autonomous agent & CLI commands (pass `--json` for machine-readable output):

```bash
spyglass status --json                 # recorder health, drop counts, DB size, paths
spyglass audit --json                  # security audit: code signing, PID churn, trackers, HTTP, inbound
spyglass report --json                 # structured traffic snapshot + refreshes summary.json
spyglass schema --json                 # exact SQLite table & column definitions
spyglass sql "SELECT process_name, COUNT(*) AS n FROM flows WHERE pid > 0 GROUP BY 1 ORDER BY 2 DESC LIMIT 10" --json
spyglass flows --hide-kernel --limit 30
spyglass events --kind tls_hello --since-min 15
spyglass inspect <flow-id>
spyglass apps --hide-kernel
spyglass domains
spyglass paths --json
```

## AI & Agent Log Access

Spyglass automatically creates a short, space-free symlink `~/.spyglass` pointing to `~/Library/Application Support/Spyglass` (and aligns file ownership to your user even when `spyglass record` runs under `sudo`):

- `~/.spyglass/spyglass.sqlite` — full SQLite WAL database (`flows`, `events`, `capture_stats` tables)
- `~/.spyglass/events.jsonl` — live append-only JSON Lines stream of every captured event (rotates at 50 MB to `events.1.jsonl`)
- `~/.spyglass/summary.json` — auto-updated JSON snapshot with totals, inbound/outbound breakdown, top apps, PID-churn flags, non-system binaries, and external incoming flows
- `spyglass report --json` — generates a fresh structured security report on demand
