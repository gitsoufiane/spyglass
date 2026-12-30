import Foundation
import SpyglassCore

private struct AgentStatusPayload: Encodable {
    let running: Bool
    let recorderPid: Int32?
    let packetsReceived: Int64
    let packetsDroppedKernel: Int64
    let packetsDroppedInterface: Int64
    let lastUpdateAgeSeconds: Double?
    let databaseExists: Bool
    let databaseSizeBytes: Int64
    let totals: StoreTotals?
    let directions: DirectionSummary?
    let interfaces: [String]
    let paths: [String: String]
    let recordCommand: String
}

extension CLIApp {
    func runStatus() throws -> Int32 {
        SpyglassPaths.ensureAgentSymlink()
        let dbPath = options.databasePath
        let dbExists = FileManager.default.fileExists(atPath: dbPath)
        let paths: [String: String] = [
            "symlink": SpyglassPaths.agentSymlinkPath(),
            "directory": URL(fileURLWithPath: dbPath).deletingLastPathComponent().path,
            "sqlite": dbPath,
            "events_jsonl": SpyglassPaths.eventsLogPath(beside: dbPath),
            "summary_json": SpyglassPaths.summaryReportPath(beside: dbPath)
        ]

        var stats: CaptureStats?
        var totals: StoreTotals?
        var directions: DirectionSummary?
        var interfaces: [String] = []
        var dbSize: Int64 = 0

        if dbExists {
            let store = try SQLiteStore(path: dbPath, readOnly: true)
            stats = try store.fetchStats()
            totals = try store.fetchTotals()
            directions = try store.fetchDirectionSummary()
            interfaces = try store.fetchInterfaces()
            dbSize = store.databaseFileSizeBytes()
        }

        let now = Date().timeIntervalSince1970
        let age = stats.map { max(0, now - $0.updatedAt) }
        let payload = AgentStatusPayload(
            running: stats?.isAlive ?? false,
            recorderPid: stats?.isAlive == true ? stats?.recorderPid : nil,
            packetsReceived: stats?.packetsReceived ?? 0,
            packetsDroppedKernel: stats?.packetsDroppedKernel ?? 0,
            packetsDroppedInterface: stats?.packetsDroppedInterface ?? 0,
            lastUpdateAgeSeconds: age,
            databaseExists: dbExists,
            databaseSizeBytes: dbSize,
            totals: totals,
            directions: directions,
            interfaces: interfaces,
            paths: paths,
            recordCommand: "sudo \(CommandLine.arguments[0]) record"
        )

        if options.jsonOutput {
            CLIFormatter.printJSON(payload)
            return 0
        }

        let state = payload.running ? "RUNNING (pid \(payload.recorderPid ?? 0))" : "STOPPED"
        print("Spyglass Status : \(state)")
        print("Logs Folder     : \(paths["symlink"] ?? "")")
        print("Database        : \(dbExists ? ByteFormatting.format(dbSize) : "not created yet")")
        if let totals {
            print("Recorded        : \(totals.flows) flows, \(totals.events) events, ↓ \(ByteFormatting.format(totals.bytesIn)) ↑ \(ByteFormatting.format(totals.bytesOut))")
        }
        print("Packets         : \(payload.packetsReceived) received, \(payload.packetsDroppedKernel) kernel drops, \(payload.packetsDroppedInterface) iface drops")
        if !interfaces.isEmpty {
            print("Interfaces      : \(interfaces.joined(separator: ", "))")
        }
        return 0
    }

    func runAudit() throws -> Int32 {
        let store = try openExistingStore(readOnly: true)
        let report = try NetworkAuditor.audit(
            store: store,
            sinceMinutes: options.sinceMinutes,
            verifyCodeSignatures: !options.noCodesign
        )
        if options.jsonOutput {
            CLIFormatter.printJSON(report)
            return 0
        }

        print("Spyglass Security & Privacy Audit (\(report.generatedAt))")
        print("  Scope   : \(report.totals.flows) flows, \(report.totals.events) events (in-init=\(report.directions.inboundInitiatedFlows), out-init=\(report.directions.outboundInitiatedFlows))")
        print("  Summary : \(report.counts.high) high, \(report.counts.warn) warn, \(report.counts.info) info")
        if report.findings.isEmpty {
            print("\nNo findings.")
            return 0
        }
        print("")
        for finding in report.findings {
            let tag = "[\(finding.severity.rawValue.uppercased())]"
            print("\(tag) (\(finding.category)) \(finding.title)")
            print("  \(finding.detail)")
        }
        return 0
    }

    func runSQL() throws -> Int32 {
        let query = options.positional.joined(separator: " ").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else {
            throw SQLiteStoreError.executeFailed("usage: spyglass sql \"SELECT ...\" [--limit N] [--json]")
        }
        let store = try openExistingStore(readOnly: true)
        let result = try store.executeReadOnlySQL(query, maxRows: max(1, options.limit))
        if options.jsonOutput {
            CLIFormatter.printJSON(result)
            return 0
        }
        if result.rows.isEmpty {
            print("(0 rows)")
            return 0
        }
        print(result.columns.joined(separator: "\t"))
        for row in result.rows {
            let line = result.columns.map { row[$0]?.displayText ?? "NULL" }.joined(separator: "\t")
            print(line)
        }
        if result.truncated {
            print("... truncated at \(result.rowCount) rows (pass --limit N for more)")
        }
        return 0
    }

    func runSchema() throws -> Int32 {
        let store = try openExistingStore(readOnly: true)
        let schemas = try store.fetchSchema()
        if options.jsonOutput {
            CLIFormatter.printJSON(schemas)
            return 0
        }
        for table in schemas {
            print("TABLE \(table.table):")
            for col in table.columns {
                print("  \(CLIFormatter.pad(col.name, width: 22)) \(col.type)")
            }
        }
        return 0
    }

    func runUI() -> Int32 {
        let resolvedExec = Bundle.main.executableURL?.resolvingSymlinksInPath().path
            ?? URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path
        var appPath: String?
        if let range = resolvedExec.range(of: ".app/") {
            appPath = String(resolvedExec[..<range.upperBound].dropLast())
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        if let appPath, FileManager.default.fileExists(atPath: appPath) {
            proc.arguments = [appPath]
        } else {
            proc.arguments = ["-a", "Spyglass"]
        }
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus
        } catch {
            fputs("error: failed to open Spyglass.app: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    func runSkill() throws -> Int32 {
        let sub = options.positional.first ?? "install"
        guard sub == "install" || sub == "print" else {
            throw SQLiteStoreError.executeFailed("usage: spyglass skill install [--skill-dir <dir>] | spyglass skill print")
        }
        if sub == "print" {
            print(SpyglassSkillTemplate.markdown)
            return 0
        }

        let agentDir = options.skillDir
            ?? ProcessInfo.processInfo.environment["PI_CODING_AGENT_DIR"]
            ?? "\(SpyglassPaths.invokingUserInfo().home)/.pi/agent"
        let skillDir = "\(agentDir)/skills/spyglass"
        let targetPath = "\(skillDir)/SKILL.md"
        try FileManager.default.createDirectory(atPath: skillDir, withIntermediateDirectories: true)
        try SpyglassSkillTemplate.markdown.write(toFile: targetPath, atomically: true, encoding: .utf8)

        if options.jsonOutput {
            CLIFormatter.printJSON(["installed": targetPath])
        } else {
            print("Installed Spyglass skill to \(targetPath)")
            print("Run /reload in Pi so sessions pick up the updated skill.")
        }
        return 0
    }
}
