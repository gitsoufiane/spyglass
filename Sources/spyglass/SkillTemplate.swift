import Foundation

enum SpyglassSkillTemplate {
    static let markdown = """
---
name: spyglass
description: >-
  Inspect, audit, and analyze all macOS network traffic (incoming and outgoing, every app and
  system service) using Spyglass (`spyglass` CLI, `Spyglass.app`, and `~/.spyglass/` logs). Use
  when asked to check network activity, see what an app or daemon connects to, find why a process
  makes requests, audit suspicious traffic or telemetry, inspect DNS/TLS SNI/QUIC/HTTP traffic,
  check incoming connections, or analyze `~/.spyglass/` logs.
---

# Spyglass

`spyglass` is a native passive macOS network recorder and inspector built on Apple `pktap,all`
(`libpcap` + BPF ring buffer). Install via Homebrew (`brew tap gitsoufiane/spyglass
https://github.com/gitsoufiane/spyglass && brew install gitsoufiane/spyglass/spyglass`), and
install this skill with `spyglass skill install`. Source:
[gitsoufiane/spyglass](https://github.com/gitsoufiane/spyglass). It never sits inline, never
blocks or slows traffic, and captures all incoming and outgoing
IPv4/IPv6/TCP/UDP/ICMP/DNS/TLS/QUIC/HTTP traffic across every app, system service, and interface
(`en0`, `lo0`, `utun*`, `awdl0`).

## Where Logs Live (No Root Needed to Read)

`~/.spyglass/` is a symlink to `~/Library/Application Support/Spyglass`:

- `~/.spyglass/summary.json` — compact live JSON snapshot (totals, inbound/outbound breakdown,
  top apps/domains, high PID-churn apps, non-system binaries, external incoming flows). Read this
  first for a one-call overview.
- `~/.spyglass/events.jsonl` — append-only JSON Lines stream of every captured event (rotates at
  50 MB to `events.1.jsonl`). Useful with `tail`, `rg`, or `jq`.
- `~/.spyglass/spyglass.sqlite` — full SQLite WAL database (`flows`, `events`, `capture_stats`).

## Autonomous Agent Workflow

Always pass `--json` when parsing results programmatically.

1. **Check recorder health and log paths:**
   ```bash
   spyglass status --json
   ```
   Verify `running`, `packetsDroppedKernel` (should be `0`), `lastUpdateAgeSeconds`, and `totals`.

2. **Run a deterministic security & privacy audit (1 command):**
   ```bash
   spyglass audit --json
   spyglass audit --since-min 30 --json
   ```
   Flags unsigned or non-system binaries (via Apple `Security.framework`), high PID-churn bursts
   (`>= 5` PIDs), telemetry/analytics domains, external plaintext HTTP, external incoming flows,
   and upload-heavy apps.

3. **Drill into specific apps, domains, protocols, or directions:**
   ```bash
   spyglass apps --hide-kernel --limit 30 --json
   spyglass domains --hide-kernel --limit 30 --json
   spyglass flows --app <name> --limit 50 --json
   spyglass flows --domain <host> --limit 50 --json
   spyglass flows --dir in --hide-loopback --hide-kernel --json
   spyglass flows --iface en0 --sort bytes --limit 25 --json
   spyglass events --kind tls_hello --since-min 15 --json
   spyglass events --kind dns_response --search <term> --json
   spyglass events --kind http_request --hide-loopback --json
   spyglass inspect <flow-id> --json
   ```

4. **Run custom read-only SQL analytics:**
   ```bash
   spyglass schema --json
   spyglass sql "SELECT process_name, parent_process, domain, SUM(bytes_out) AS tx \\
     FROM flows WHERE pid > 0 GROUP BY 1,2,3 ORDER BY tx DESC LIMIT 20" --json
   ```
   `spyglass sql` opens SQLite strictly read-only and blocks writes and multi-statement queries.

5. **Open the desktop inspector or prune old data:**
   ```bash
   spyglass ui
   spyglass prune --keep-hours 24
   ```

## Starting Capture (Requires Root / Sudo)

Reading logs and querying `spyglass` never need root. Only starting `pktap,all` capture needs
`sudo`:

- If `spyglass status --json` shows `"running": false` and live capture is needed, do not hang an
  automated bash tool waiting for a sudo password.
- Ask the user to click **Start Capture…** in `Spyglass.app` (`spyglass ui`), or write a short
  script in `/tmp/pi-run/spyglass-record.sh` calling `sudo spyglass record` (or `--duration N`)
  and give `! bash /tmp/pi-run/spyglass-record.sh`.

## Capabilities & Limits

- **Captured passively (0% network impact):** Process name, PID, delegated effective app (`Safari`
  behind `nsurlsessiond`), parent process (`parent_pid`/`parent_process`), executable path,
  direction (`in`/`out`/`both`), interface, endpoints, byte/packet counts, DNS queries/answers
  (with IP→domain correlation), TLS ClientHello (SNI, ALPN, version), QUIC v1/v2 Initial SNI/ALPN,
  and plaintext HTTP/1.x headers and body preview.
- **Not captured passively:** End-to-end encrypted HTTPS request paths, headers, and payloads (by
  design, to avoid inline MITM proxying or breaking certificate pinning).

## Pitfalls

- Default `flows` includes unattributed trailing `kernel` packets from older sessions; pass
  `--hide-kernel` when focusing on user apps and daemons.
- Always check `parent_process` (`spyglass inspect <id>`) when investigating unexpected
  short-lived CLI bursts (such as a hook or extension spawning a CLI tool).
- After editing this skill in the Spyglass repo, rebuild and run `spyglass skill install`, then
  `/reload` in Pi.

## Verification

- `spyglass status --json` exits 0 and returns valid JSON with `~/.spyglass/` paths.
- `spyglass audit --json` exits 0 and returns `counts` and `findings`.
"""
}
