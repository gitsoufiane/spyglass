import Darwin
import Foundation
import SpyglassCore

final class CLIApp {
    let options: CLIOptions

    init(options: CLIOptions) {
        self.options = options
    }

    func run() -> Int32 {
        let handlers: [String: () throws -> Int32] = [
            "record": { try self.runRecord() },
            "status": { try self.runStatus() },
            "audit": { try self.runAudit() },
            "sql": { try self.runSQL() },
            "schema": { try self.runSchema() },
            "ui": { self.runUI() },
            "skill": { try self.runSkill() },
            "flows": { try self.runFlows() },
            "events": { try self.runEvents() },
            "inspect": { try self.runInspect() },
            "apps": { try self.runApps() },
            "domains": { try self.runDomains() },
            "stats": { try self.runStats() },
            "report": { try self.runReport() },
            "paths": { self.runPaths() },
            "prune": { try self.runPrune() },
            "clear": { try self.runClear() },
            "doctor": { self.runDoctor() }
        ]
        do {
            if let handler = handlers[options.command] {
                return try handler()
            }
            printUsage()
            return 0
        } catch {
            if options.jsonOutput {
                CLIFormatter.printJSON(["error": error.localizedDescription])
            } else {
                fputs("error: \(error.localizedDescription)\n", stderr)
            }
            return 1
        }
    }

    func openExistingStore(readOnly: Bool) throws -> SQLiteStore {
        guard FileManager.default.fileExists(atPath: options.databasePath) else {
            throw SQLiteStoreError.openFailed("no database at \(options.databasePath) — run `sudo spyglass record` first")
        }
        return try SQLiteStore(path: options.databasePath, readOnly: readOnly)
    }
}

private extension CLIApp {
    func runRecord() throws -> Int32 {
        let config = CaptureConfig(
            interfaceSpec: options.interfaceSpec,
            databasePath: options.databasePath,
            pcapngPath: options.pcapngPath,
            bpfFilter: options.bpfFilter,
            bufferBytes: Int32(options.bufferMB * 1024 * 1024)
        )
        let engine = try CaptureEngine(config: config)

        signal(SIGINT, SIG_IGN)
        signal(SIGTERM, SIG_IGN)
        let sigQueue = DispatchQueue(label: "spyglass.cli.signals")
        let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: sigQueue)
        let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: sigQueue)
        intSrc.setEventHandler { engine.stop() }
        termSrc.setEventHandler { engine.stop() }
        intSrc.resume()
        termSrc.resume()

        var durationTimer: DispatchSourceTimer?
        if let seconds = options.durationSeconds, seconds > 0 {
            let timer = DispatchSource.makeTimerSource(queue: sigQueue)
            timer.schedule(deadline: .now() + seconds)
            timer.setEventHandler { engine.stop() }
            timer.resume()
            durationTimer = timer
        }

        let statusTimer = startStatusPrinter(engine: engine, queue: sigQueue)
        if !options.quiet {
            print("Spyglass passive capture started (zero network blocking)")
            print("  interface: \(config.interfaceSpec)")
            print("  database : \(config.databasePath)")
            if let pcap = config.pcapngPath {
                print("  pcapng   : \(pcap)")
            }
            print("Press Ctrl+C to stop.")
        }

        do {
            try engine.start()
        } catch {
            statusTimer?.cancel()
            durationTimer?.cancel()
            fputs("error: \(error.localizedDescription)\n", stderr)
            if geteuid() != 0 {
                fputs("hint: macOS pktap capture requires root privileges. Run:\n", stderr)
                fputs("  sudo \(CommandLine.arguments[0]) record\n", stderr)
            }
            return 1
        }

        statusTimer?.cancel()
        durationTimer?.cancel()
        intSrc.cancel()
        termSrc.cancel()

        if !options.quiet {
            let totals = try? engine.store.fetchTotals()
            let stats = engine.currentStats(isRunning: false)
            print("\nStopped cleanly.")
            print("  packets : \(stats.packetsReceived) (kernel drops: \(stats.packetsDroppedKernel))")
            if let totals {
                print("  stored  : \(totals.flows) flows, \(totals.events) events, ↓ \(ByteFormatting.format(totals.bytesIn)) ↑ \(ByteFormatting.format(totals.bytesOut))")
            }
        }
        return 0
    }

    func startStatusPrinter(engine: CaptureEngine, queue: DispatchQueue) -> DispatchSourceTimer? {
        guard !options.quiet else { return nil }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2.0, repeating: 2.0)
        timer.setEventHandler {
            let stats = engine.currentStats(isRunning: true)
            let totals = try? engine.store.fetchTotals()
            let flows = totals?.flows ?? 0
            let events = totals?.events ?? 0
            let line = "\r[live] pkts=\(stats.packetsReceived) drops=\(stats.packetsDroppedKernel) flows=\(flows) events=\(events)    "
            fputs(line, stdout)
            fflush(stdout)
        }
        timer.resume()
        return timer
    }

    func runFlows() throws -> Int32 {
        let store = try openExistingStore(readOnly: true)
        let flows = try store.fetchFlows(filter: options.makeQueryFilter())
        if options.jsonOutput {
            CLIFormatter.printJSON(flows)
            return 0
        }
        if flows.isEmpty {
            print("No matching flows.")
            return 0
        }
        let header = [
            CLIFormatter.pad("ID", width: 6),
            CLIFormatter.pad("TIME", width: 12),
            CLIFormatter.pad("DIR", width: 4),
            CLIFormatter.pad("APP", width: 22),
            CLIFormatter.pad("PROTO", width: 10),
            CLIFormatter.pad("HOST / REMOTE", width: 32),
            CLIFormatter.pad("IFACE", width: 7),
            CLIFormatter.pad("BYTES", width: 16),
            "SUMMARY"
        ].joined(separator: " ")
        print(header)
        print(String(repeating: "-", count: 126))
        for flow in flows {
            let bytes = "↓\(ByteFormatting.format(flow.bytesIn)) ↑\(ByteFormatting.format(flow.bytesOut))"
            let row = [
                CLIFormatter.pad("\(flow.id)", width: 6),
                CLIFormatter.pad(CLIFormatter.formatTime(flow.lastSeen), width: 12),
                CLIFormatter.pad(flow.directionSymbol, width: 4),
                CLIFormatter.pad(flow.displayApp, width: 22),
                CLIFormatter.pad(flow.appProtocol, width: 10),
                CLIFormatter.pad(flow.displayHost, width: 32),
                CLIFormatter.pad(flow.interfaceName, width: 7),
                CLIFormatter.pad(bytes, width: 16),
                flow.summary
            ].joined(separator: " ")
            print(row)
        }
        return 0
    }

    func runEvents() throws -> Int32 {
        let store = try openExistingStore(readOnly: true)
        let events = try store.fetchEvents(filter: options.makeQueryFilter())
        if options.jsonOutput {
            CLIFormatter.printJSON(events)
            return 0
        }
        if events.isEmpty {
            print("No matching events.")
            return 0
        }
        for event in events {
            let time = CLIFormatter.formatTime(event.timestamp)
            let dir = event.direction == "in" ? "↓" : "↑"
            let app = CLIFormatter.pad(event.displayApp, width: 20)
            let kind = CLIFormatter.pad(event.kind, width: 14)
            print("\(time) \(dir) \(app) \(kind) \(event.summary)")
        }
        return 0
    }

    func runInspect() throws -> Int32 {
        guard let target = options.positional.first else {
            fputs("usage: spyglass inspect <flow-id>\n", stderr)
            return 1
        }
        let store = try openExistingStore(readOnly: true)
        guard let flow = try store.fetchFlow(byIdOrKey: target) else {
            fputs("Flow not found: \(target)\n", stderr)
            return 1
        }
        let events = try store.fetchEvents(forFlowKey: flow.flowKey)
        if options.jsonOutput {
            struct InspectPayload: Encodable {
                let flow: FlowRecord
                let events: [RequestEvent]
            }
            CLIFormatter.printJSON(InspectPayload(flow: flow, events: events))
            return 0
        }

        print("Flow #\(flow.id) (\(flow.appProtocol) / \(flow.transportProtocol))")
        print("  App      : \(flow.displayApp) (pid \(flow.pid)\(flow.effectivePid > 0 ? ", epid \(flow.effectivePid)" : ""))")
        if !flow.parentProcess.isEmpty && flow.parentPid > 0 {
            print("  Spawned  : \(flow.parentProcess) (ppid \(flow.parentPid))")
        }
        if !flow.processPath.isEmpty { print("  Binary   : \(flow.processPath)") }
        print("  Direction: \(flow.direction) (initiated: \(flow.initialDirection)) on \(flow.interfaceName)")
        print("  Endpoints: \(flow.localIP):\(flow.localPort) <-> \(flow.remoteIP):\(flow.remotePort)")
        if !flow.domain.isEmpty { print("  Domain   : \(flow.domain)") }
        print("  Traffic  : ↓ \(ByteFormatting.format(flow.bytesIn)) (\(flow.packetsIn) pkts) | ↑ \(ByteFormatting.format(flow.bytesOut)) (\(flow.packetsOut) pkts)")
        if !flow.tlsVersion.isEmpty { print("  TLS      : \(flow.tlsVersion) alpn=\(flow.tlsALPN)") }
        if !flow.httpMethod.isEmpty { print("  HTTP     : \(flow.httpMethod) \(flow.httpPath) status=\(flow.httpStatus)") }
        print("\nEvents (\(events.count)):")
        for event in events {
            print("  [\(CLIFormatter.formatTime(event.timestamp))] \(event.kind) (\(event.direction)) — \(event.summary)")
            if event.detailsJSON != "{}" {
                print(CLIFormatter.prettyJSON(event.detailsJSON))
            }
        }
        return 0
    }

    func runApps() throws -> Int32 {
        let store = try openExistingStore(readOnly: true)
        let sinceTs = options.sinceMinutes.map { Date().timeIntervalSince1970 - ($0 * 60.0) }
        let apps = try store.fetchTopApps(limit: options.limit, sinceTimestamp: sinceTs, hideKernel: options.hideKernel)
        if options.jsonOutput {
            CLIFormatter.printJSON(apps)
            return 0
        }
        for app in apps {
            let name = CLIFormatter.pad(app.processName, width: 24)
            let count = CLIFormatter.pad("\(app.flowCount)", width: 6)
            let pids = CLIFormatter.pad("\(app.distinctPids)", width: 4)
            let rxBytes = ByteFormatting.format(app.bytesIn)
            let txBytes = ByteFormatting.format(app.bytesOut)
            print("\(name) pids=\(pids) flows=\(count) domains=\(app.uniqueDomains) ↓\(rxBytes) ↑\(txBytes)")
        }
        return 0
    }

    func runDomains() throws -> Int32 {
        let store = try openExistingStore(readOnly: true)
        let sinceTs = options.sinceMinutes.map { Date().timeIntervalSince1970 - ($0 * 60.0) }
        let domains = try store.fetchTopDomains(limit: options.limit, sinceTimestamp: sinceTs, hideKernel: options.hideKernel)
        if options.jsonOutput {
            CLIFormatter.printJSON(domains)
            return 0
        }
        for item in domains {
            let host = CLIFormatter.pad(item.domain, width: 40)
            let count = CLIFormatter.pad("\(item.flowCount)", width: 6)
            let rxBytes = ByteFormatting.format(item.bytesIn)
            let txBytes = ByteFormatting.format(item.bytesOut)
            print("\(host) apps=\(item.appCount) flows=\(count) ↓\(rxBytes) ↑\(txBytes)")
        }
        return 0
    }

    func runStats() throws -> Int32 {
        let store = try openExistingStore(readOnly: true)
        let totals = try store.fetchTotals()
        let live = try store.fetchStats()
        if options.jsonOutput {
            struct StatsPayload: Encodable {
                let totals: StoreTotals
                let capture: CaptureStats?
            }
            CLIFormatter.printJSON(StatsPayload(totals: totals, capture: live))
            return 0
        }
        print("Database : \(options.databasePath) (\(ByteFormatting.format(store.databaseFileSizeBytes())))")
        print("Flows    : \(totals.flows)")
        print("Events   : \(totals.events)")
        print("Traffic  : ↓ \(ByteFormatting.format(totals.bytesIn)) | ↑ \(ByteFormatting.format(totals.bytesOut))")
        if let live {
            let state = live.isAlive ? "RUNNING (pid \(live.recorderPid))" : "STOPPED"
            print("Recorder : \(state) on \(live.interfaceSpec)")
            print("Packets  : \(live.packetsReceived) received, \(live.packetsDroppedKernel) kernel drops, \(live.packetsDroppedInterface) iface drops")
        }
        return 0
    }

    func runReport() throws -> Int32 {
        let store = try openExistingStore(readOnly: true)
        let sinceTs = options.sinceMinutes.map { Date().timeIntervalSince1970 - ($0 * 60.0) }
        let report = try store.buildSecurityReport(sinceTimestamp: sinceTs)
        let exporter = AgentLogExporter(databasePath: options.databasePath)
        exporter.writeSummary(from: store, sinceTimestamp: sinceTs)
        if options.jsonOutput {
            CLIFormatter.printJSON(report)
            return 0
        }
        print("Spyglass Security & Traffic Report (\(report.generatedAt))")
        print("  Logs      : \(report.symlinkDirectory)/  (-> \(report.logDirectory))")
        print("  SQLite    : \(report.databasePath) (\(ByteFormatting.format(report.databaseSizeBytes)))")
        print("  JSONL     : \(report.eventsLogPath)")
        print("  Summary   : \(report.summaryPath)")
        print("  Traffic   : \(report.totals.flows) flows, \(report.totals.events) events, ↓ \(ByteFormatting.format(report.totals.bytesIn)) ↑ \(ByteFormatting.format(report.totals.bytesOut))")
        print("  Directions: in-init=\(report.directions.inboundInitiatedFlows) out-init=\(report.directions.outboundInitiatedFlows) both=\(report.directions.bidirectionalFlows)")
        print("  Interfaces: \(report.interfaces.joined(separator: ", "))")
        if !report.highChurnApps.isEmpty {
            print("\nHigh PID-Churn Apps (>=5 PIDs):")
            for app in report.highChurnApps {
                print("  - \(app.processName): \(app.distinctPids) PIDs, \(app.flowCount) flows, ↑ \(ByteFormatting.format(app.bytesOut))")
            }
        }
        if !report.nonSystemApps.isEmpty {
            print("\nNon-System Binaries:")
            for app in report.nonSystemApps {
                print("  - \(app.processName) (\(app.processPath)) ↑ \(ByteFormatting.format(app.bytesOut))")
            }
        }
        return 0
    }

    func runPaths() -> Int32 {
        SpyglassPaths.ensureAgentSymlink()
        let dbPath = options.databasePath
        let payload: [String: String] = [
            "symlink": SpyglassPaths.agentSymlinkPath(),
            "directory": URL(fileURLWithPath: dbPath).deletingLastPathComponent().path,
            "sqlite": dbPath,
            "events_jsonl": SpyglassPaths.eventsLogPath(beside: dbPath),
            "summary_json": SpyglassPaths.summaryReportPath(beside: dbPath)
        ]
        if options.jsonOutput {
            CLIFormatter.printJSON(payload)
        } else {
            print("Spyglass Log Locations (AI & Agent Accessible):")
            print("  Folder  : \(payload["symlink"] ?? "")  (-> \(payload["directory"] ?? ""))")
            print("  SQLite  : \(payload["sqlite"] ?? "")")
            print("  JSONL   : \(payload["events_jsonl"] ?? "")")
            print("  Summary : \(payload["summary_json"] ?? "")")
        }
        return 0
    }

    func runPrune() throws -> Int32 {
        let store = try openExistingStore(readOnly: false)
        let cutoff = Date().timeIntervalSince1970 - Double(options.keepHours * 3600)
        try store.pruneOlderThan(cutoffTimestamp: cutoff)
        let totals = try store.fetchTotals()
        print("Pruned records older than \(options.keepHours)h. Remaining: \(totals.flows) flows, \(totals.events) events.")
        return 0
    }

    func runClear() throws -> Int32 {
        let store = try openExistingStore(readOnly: false)
        try store.clearAll()
        print("Cleared all recorded flows and events in \(options.databasePath).")
        return 0
    }

    func runDoctor() -> Int32 {
        let euid = geteuid()
        let bpfReadable = access("/dev/bpf0", R_OK) == 0
        let dbPath = options.databasePath
        let dbExists = FileManager.default.fileExists(atPath: dbPath)
        print("Spyglass Environment Check")
        print("  euid            : \(euid) (\(euid == 0 ? "root — ready for pktap,all" : "standard user — use sudo for pktap,all"))")
        print("  /dev/bpf0 read  : \(bpfReadable ? "yes" : "no (root required)")")
        print("  default DB path : \(dbPath) (\(dbExists ? "exists" : "not created yet"))")
        print("  capture mode    : passive kernel pktap,all (0% network blocking/latency)")
        print("\nStart recording all system + app traffic:")
        print("  sudo \(CommandLine.arguments[0]) record")
        return 0
    }

    func printUsage() {
        print("""
        Spyglass — Native passive macOS network recorder & inspector (zero network blocking)

        USAGE:
          sudo spyglass record [options]   Record all incoming/outgoing app & system traffic via pktap,all
          spyglass status [--json]         Recorder health, packet drops, DB size, and ~/.spyglass/ paths
          spyglass audit [--json]          Security & privacy audit (code signing, churn, trackers, HTTP, inbound)
          spyglass report [--json]         Structured traffic & security summary + refresh summary.json
          spyglass sql "<SELECT>" [--json] Run a read-only SQL query against the Spyglass SQLite database
          spyglass schema [--json]         Print exact SQLite table/column names for agents and scripts
          spyglass flows [filters]         List recorded connections/flows
          spyglass events [filters]        List protocol events (DNS, TLS SNI, HTTP, QUIC, flow_start)
          spyglass inspect <flow-id>       Show full details & events for one flow
          spyglass apps [--limit N]        Top apps by traffic volume and PID count
          spyglass domains [--limit N]     Top domains by traffic volume
          spyglass stats                   Show capture & database statistics
          spyglass paths [--json]          Show agent-accessible log file paths (~/.spyglass/)
          spyglass ui                      Open the native Spyglass.app desktop inspector
          spyglass skill install           Install the Spyglass Pi skill to ~/.pi/agent/skills/spyglass/SKILL.md
          spyglass prune [--keep-hours N]  Delete flows/events older than N hours (default 24)
          spyglass clear                   Delete recorded flows and events
          spyglass doctor                  Check BPF/pktap privileges and paths

        RECORD OPTIONS:
          --db <path>                      SQLite database path (default: ~/Library/Application Support/Spyglass/spyglass.sqlite)
          -i, --interface <spec>           Interface spec (default: pktap,all)
          --pcapng <file>                  Also write Wireshark-compatible PCAPNG with process metadata
          --buffer-mb <N>                  Kernel BPF ring buffer size in MB (default: 16)
          -d, --duration <sec>             Stop automatically after N seconds
          -q, --quiet                      Suppress live status output

        QUERY FILTERS:
          --app <name> --domain <host> --dir <in|out> --proto <HTTPS/TLS|HTTP|DNS|QUIC|TCP|UDP>
          --iface <en0|lo0|utun*> --kind <dns_query|dns_response|tls_hello|http_request|http_response|quic_initial|flow_start>
          --since-min <N> --hide-kernel --hide-loopback --sort <recent|bytes|out|in|packets> --no-codesign
          -s, --search <text> -n, --limit <N> --json
        """)
    }
}

let parsedOptions = CLIParser.parse(CommandLine.arguments)
let exitCode = CLIApp(options: parsedOptions).run()
exit(exitCode)
