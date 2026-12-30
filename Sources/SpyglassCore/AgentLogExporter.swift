import Foundation
import SQLite3

public struct DirectionSummary: Sendable, Codable, Equatable {
    public let inboundOnlyFlows: Int64
    public let outboundOnlyFlows: Int64
    public let bidirectionalFlows: Int64
    public let inboundInitiatedFlows: Int64
    public let outboundInitiatedFlows: Int64
}

public struct IncomingFlowSummary: Sendable, Codable, Equatable {
    public let processName: String
    public let processPath: String
    public let interfaceName: String
    public let appProtocol: String
    public let localPort: Int
    public let remoteIP: String
    public let remotePort: Int
    public let domain: String
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let lastSeen: Double
}

public struct NetworkSecurityReport: Sendable, Codable {
    public let generatedAt: String
    public let logDirectory: String
    public let symlinkDirectory: String
    public let databasePath: String
    public let eventsLogPath: String
    public let summaryPath: String
    public let databaseSizeBytes: Int64
    public let captureStats: CaptureStats?
    public let totals: StoreTotals
    public let directions: DirectionSummary
    public let interfaces: [String]
    public let topApps: [AppSummary]
    public let topDomains: [DomainSummary]
    public let highChurnApps: [AppSummary]
    public let nonSystemApps: [AppSummary]
    public let incomingExternalFlows: [IncomingFlowSummary]
}

/// Writes agent-friendly streaming JSONL events (`events.jsonl`, rotated at 50 MB)
/// and an atomic `summary.json` snapshot beside the SQLite database off the capture hot path.
public final class AgentLogExporter: @unchecked Sendable {
    public let eventsLogPath: String
    public let summaryPath: String
    public let maxBytesBeforeRotate: Int64

    private let lock = NSLock()
    private let encoder: JSONEncoder = {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return enc
    }()

    public init(databasePath: String, maxBytesBeforeRotate: Int64 = 50 * 1024 * 1024) {
        self.eventsLogPath = SpyglassPaths.eventsLogPath(beside: databasePath)
        self.summaryPath = SpyglassPaths.summaryReportPath(beside: databasePath)
        self.maxBytesBeforeRotate = maxBytesBeforeRotate
    }

    public func appendEvents(_ events: [RequestEvent]) {
        guard !events.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }

        var payload = Data()
        payload.reserveCapacity(events.count * 256)
        for event in events {
            if let encoded = try? encoder.encode(event) {
                payload.append(encoded)
                payload.append(0x0A)
            }
        }
        guard !payload.isEmpty else { return }

        rotateIfNeededLocked()
        do {
            try SpyglassPaths.ensureParentDirectory(for: eventsLogPath)
            if !FileManager.default.fileExists(atPath: eventsLogPath) {
                FileManager.default.createFile(atPath: eventsLogPath, contents: nil)
            }
            let url = URL(fileURLWithPath: eventsLogPath)
            let handle = try FileHandle(forWritingTo: url)
            defer { try? handle.close() }
            try handle.seekToEnd()
            try handle.write(contentsOf: payload)
            SpyglassPaths.alignFileOwnershipAndMode(path: eventsLogPath, mode: 0o644)
        } catch {
            // Best-effort log export: never interrupt SQLite persistence or capture.
        }
    }

    public func writeSummary(from store: SQLiteStore, sinceTimestamp: Double? = nil) {
        guard let report = try? store.buildSecurityReport(sinceTimestamp: sinceTimestamp) else { return }
        lock.lock()
        defer { lock.unlock() }

        let prettyEncoder = JSONEncoder()
        prettyEncoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? prettyEncoder.encode(report) else { return }

        let tempPath = summaryPath + ".tmp"
        do {
            try SpyglassPaths.ensureParentDirectory(for: summaryPath)
            try data.write(to: URL(fileURLWithPath: tempPath), options: .atomic)
            _ = rename(tempPath, summaryPath)
            SpyglassPaths.alignFileOwnershipAndMode(path: summaryPath, mode: 0o644)
        } catch {
            try? FileManager.default.removeItem(atPath: tempPath)
        }
    }

    private func rotateIfNeededLocked() {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: eventsLogPath),
              let size = attrs[.size] as? NSNumber,
              size.int64Value >= maxBytesBeforeRotate else {
            return
        }
        let backup = eventsLogPath.replacingOccurrences(of: ".jsonl", with: ".1.jsonl")
        try? FileManager.default.removeItem(atPath: backup)
        try? FileManager.default.moveItem(atPath: eventsLogPath, toPath: backup)
        SpyglassPaths.alignFileOwnershipAndMode(path: backup, mode: 0o644)
    }
}

public extension SQLiteStore {
    func buildSecurityReport(sinceTimestamp: Double? = nil) throws -> NetworkSecurityReport {
        let totals = try fetchTotals(sinceTimestamp: sinceTimestamp, hideKernel: false)
        let stats = try fetchStats()
        let interfaces = try fetchInterfaces()
        let allApps = try fetchTopApps(limit: 100, sinceTimestamp: sinceTimestamp, hideKernel: true)
        let topDomains = try fetchTopDomains(limit: 25, sinceTimestamp: sinceTimestamp, hideKernel: true)
        let directions = try fetchDirectionSummary(sinceTimestamp: sinceTimestamp)
        let incoming = try fetchIncomingExternalFlows(limit: 25, sinceTimestamp: sinceTimestamp)

        let highChurn = allApps.filter { $0.distinctPids >= 5 }
        let systemPrefixes = ["/System/", "/usr/", "/Applications/", "/Library/", "/opt/homebrew/", "/private/var/run/com.apple."]
        let nonSystem = allApps.filter { app in
            !app.processPath.isEmpty && !systemPrefixes.contains { app.processPath.hasPrefix($0) }
        }

        let dir = URL(fileURLWithPath: path).deletingLastPathComponent().path
        return NetworkSecurityReport(
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            logDirectory: dir,
            symlinkDirectory: SpyglassPaths.agentSymlinkPath(),
            databasePath: path,
            eventsLogPath: SpyglassPaths.eventsLogPath(beside: path),
            summaryPath: SpyglassPaths.summaryReportPath(beside: path),
            databaseSizeBytes: databaseFileSizeBytes(),
            captureStats: stats,
            totals: totals,
            directions: directions,
            interfaces: interfaces,
            topApps: Array(allApps.prefix(25)),
            topDomains: topDomains,
            highChurnApps: highChurn,
            nonSystemApps: nonSystem,
            incomingExternalFlows: incoming
        )
    }

    func fetchDirectionSummary(sinceTimestamp: Double? = nil) throws -> DirectionSummary {
        lock.lock()
        defer { lock.unlock() }

        let whereSQL = sinceTimestamp != nil ? "WHERE last_seen >= ?" : ""
        let sql = """
            SELECT
                COALESCE(SUM(CASE WHEN direction = 'in' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN direction = 'out' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN direction = 'both' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN initial_direction = 'in' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN initial_direction = 'out' THEN 1 ELSE 0 END), 0)
            FROM flows \(whereSQL);
            """
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        if let since = sinceTimestamp {
            bindValues([.double(since)], to: stmt)
        }
        guard sqlite3_step(stmt) == SQLITE_ROW else {
            return DirectionSummary(
                inboundOnlyFlows: 0, outboundOnlyFlows: 0, bidirectionalFlows: 0,
                inboundInitiatedFlows: 0, outboundInitiatedFlows: 0
            )
        }
        return DirectionSummary(
            inboundOnlyFlows: sqlite3_column_int64(stmt, 0),
            outboundOnlyFlows: sqlite3_column_int64(stmt, 1),
            bidirectionalFlows: sqlite3_column_int64(stmt, 2),
            inboundInitiatedFlows: sqlite3_column_int64(stmt, 3),
            outboundInitiatedFlows: sqlite3_column_int64(stmt, 4)
        )
    }

    func fetchIncomingExternalFlows(limit: Int = 25, sinceTimestamp: Double? = nil) throws -> [IncomingFlowSummary] {
        lock.lock()
        defer { lock.unlock() }

        var clauses = ["initial_direction = 'in'", "interface_name != 'lo0'", "pid > 0"]
        var bindings: [SQLBindValue] = []
        if let since = sinceTimestamp {
            clauses.append("last_seen >= ?")
            bindings.append(.double(since))
        }
        let sql = """
            SELECT process_name, MAX(process_path), interface_name, app_protocol,
                   local_port, remote_ip, remote_port, MAX(domain),
                   SUM(bytes_in), SUM(bytes_out), MAX(last_seen)
            FROM flows
            WHERE \(clauses.joined(separator: " AND "))
            GROUP BY process_name, interface_name, app_protocol, local_port, remote_ip, remote_port
            ORDER BY SUM(bytes_in) DESC
            LIMIT ?;
            """
        bindings.append(.int64(Int64(max(1, limit))))
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        bindValues(bindings, to: stmt)

        var rows: [IncomingFlowSummary] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            rows.append(IncomingFlowSummary(
                processName: colText(stmt, 0),
                processPath: colText(stmt, 1),
                interfaceName: colText(stmt, 2),
                appProtocol: colText(stmt, 3),
                localPort: Int(sqlite3_column_int(stmt, 4)),
                remoteIP: colText(stmt, 5),
                remotePort: Int(sqlite3_column_int(stmt, 6)),
                domain: colText(stmt, 7),
                bytesIn: sqlite3_column_int64(stmt, 8),
                bytesOut: sqlite3_column_int64(stmt, 9),
                lastSeen: sqlite3_column_double(stmt, 10)
            ))
        }
        return rows
    }
}
