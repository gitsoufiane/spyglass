import Foundation
import SQLite3

public extension SQLiteStore {
    func fetchTopApps(
        limit: Int = 50,
        sinceTimestamp: Double? = nil,
        hideKernel: Bool = false
    ) throws -> [AppSummary] {
        lock.lock()
        defer { lock.unlock() }

        var clauses: [String] = []
        var bindings: [SQLBindValue] = []
        if hideKernel { clauses.append("pid > 0") }
        if let since = sinceTimestamp {
            clauses.append("last_seen >= ?")
            bindings.append(.double(since))
        }
        let whereSQL = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
        let sql = """
            SELECT process_name,
                   MAX(process_path) AS process_path,
                   COUNT(*) AS flow_count,
                   COUNT(DISTINCT CASE WHEN pid > 0 THEN pid END) AS distinct_pids,
                   COUNT(DISTINCT CASE WHEN domain != '' THEN domain END) AS unique_domains,
                   COALESCE(SUM(bytes_in), 0),
                   COALESCE(SUM(bytes_out), 0),
                   MAX(last_seen)
            FROM flows
            \(whereSQL)
            GROUP BY process_name
            ORDER BY (SUM(bytes_in) + SUM(bytes_out)) DESC, flow_count DESC
            LIMIT ?;
            """
        bindings.append(.int64(Int64(max(1, limit))))

        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        bindValues(bindings, to: stmt)

        var rows: [AppSummary] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            rows.append(AppSummary(
                processName: colText(stmt, 0),
                processPath: colText(stmt, 1),
                flowCount: sqlite3_column_int64(stmt, 2),
                distinctPids: sqlite3_column_int64(stmt, 3),
                uniqueDomains: sqlite3_column_int64(stmt, 4),
                bytesIn: sqlite3_column_int64(stmt, 5),
                bytesOut: sqlite3_column_int64(stmt, 6),
                lastSeen: sqlite3_column_double(stmt, 7)
            ))
        }
        return rows
    }

    func fetchTopDomains(
        limit: Int = 50,
        sinceTimestamp: Double? = nil,
        hideKernel: Bool = false
    ) throws -> [DomainSummary] {
        lock.lock()
        defer { lock.unlock() }

        var clauses = ["domain != ''"]
        var bindings: [SQLBindValue] = []
        if hideKernel { clauses.append("pid > 0") }
        if let since = sinceTimestamp {
            clauses.append("last_seen >= ?")
            bindings.append(.double(since))
        }
        let whereSQL = "WHERE " + clauses.joined(separator: " AND ")
        let sql = """
            SELECT domain,
                   COUNT(*) AS flow_count,
                   COUNT(DISTINCT process_name) AS app_count,
                   MAX(CASE WHEN pid > 0 THEN process_name ELSE '' END) AS top_app,
                   COALESCE(SUM(bytes_in), 0),
                   COALESCE(SUM(bytes_out), 0),
                   MAX(last_seen)
            FROM flows
            \(whereSQL)
            GROUP BY domain
            ORDER BY (SUM(bytes_in) + SUM(bytes_out)) DESC, flow_count DESC
            LIMIT ?;
            """
        bindings.append(.int64(Int64(max(1, limit))))

        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        bindValues(bindings, to: stmt)

        var rows: [DomainSummary] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            rows.append(DomainSummary(
                domain: colText(stmt, 0),
                flowCount: sqlite3_column_int64(stmt, 1),
                appCount: sqlite3_column_int64(stmt, 2),
                topApp: colText(stmt, 3),
                bytesIn: sqlite3_column_int64(stmt, 4),
                bytesOut: sqlite3_column_int64(stmt, 5),
                lastSeen: sqlite3_column_double(stmt, 6)
            ))
        }
        return rows
    }

    func fetchTimelineBuckets(
        sinceTimestamp: Double,
        bucketSeconds: Int = 10,
        hideKernel: Bool = false
    ) throws -> [TrafficBucket] {
        lock.lock()
        defer { lock.unlock() }

        let bucket = max(1, bucketSeconds)
        let kernelClause = hideKernel ? "AND pid > 0" : ""
        let sql = """
            SELECT CAST(last_seen / ? AS INTEGER) * ? AS bucket_ts,
                   COALESCE(SUM(bytes_in), 0),
                   COALESCE(SUM(bytes_out), 0),
                   COUNT(*)
            FROM flows
            WHERE last_seen >= ? \(kernelClause)
            GROUP BY bucket_ts
            ORDER BY bucket_ts ASC
            LIMIT 180;
            """
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        bindValues([.int64(Int64(bucket)), .int64(Int64(bucket)), .double(sinceTimestamp)], to: stmt)

        var rows: [TrafficBucket] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            rows.append(TrafficBucket(
                timestamp: sqlite3_column_double(stmt, 0),
                bytesIn: sqlite3_column_int64(stmt, 1),
                bytesOut: sqlite3_column_int64(stmt, 2),
                flowCount: sqlite3_column_int64(stmt, 3)
            ))
        }
        return rows
    }

    func fetchInterfaces() throws -> [String] {
        lock.lock()
        defer { lock.unlock() }

        let sql = "SELECT DISTINCT interface_name FROM flows WHERE interface_name != '' ORDER BY interface_name ASC;"
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }

        var interfaces: [String] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            interfaces.append(colText(stmt, 0))
        }
        return interfaces
    }

    func fetchStats() throws -> CaptureStats? {
        lock.lock()
        defer { lock.unlock() }

        let sql = """
            SELECT session_id, started_at, updated_at, recorder_pid,
                   packets_received, packets_dropped_kernel, packets_dropped_interface,
                   bytes_captured, active_flows, interface_spec, is_running
            FROM capture_stats WHERE id = 1;
            """
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        return CaptureStats(
            sessionId: colText(stmt, 0),
            startedAt: sqlite3_column_double(stmt, 1),
            updatedAt: sqlite3_column_double(stmt, 2),
            recorderPid: Int32(sqlite3_column_int(stmt, 3)),
            packetsReceived: sqlite3_column_int64(stmt, 4),
            packetsDroppedKernel: sqlite3_column_int64(stmt, 5),
            packetsDroppedInterface: sqlite3_column_int64(stmt, 6),
            bytesCaptured: sqlite3_column_int64(stmt, 7),
            activeFlows: sqlite3_column_int64(stmt, 8),
            interfaceSpec: colText(stmt, 9),
            isRunning: sqlite3_column_int(stmt, 10) != 0
        )
    }

    func fetchTotals(sinceTimestamp: Double? = nil, hideKernel: Bool = false) throws -> StoreTotals {
        lock.lock()
        defer { lock.unlock() }

        var clauses: [String] = []
        var bindings: [SQLBindValue] = []
        if hideKernel { clauses.append("pid > 0") }
        if let since = sinceTimestamp {
            clauses.append("last_seen >= ?")
            bindings.append(.double(since))
        }
        let whereSQL = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
        let flowSQL = "SELECT COUNT(*), COALESCE(SUM(bytes_in), 0), COALESCE(SUM(bytes_out), 0) FROM flows \(whereSQL);"
        let flowStmt = try prepareLocked(flowSQL)
        defer { sqlite3_finalize(flowStmt) }
        bindValues(bindings, to: flowStmt)

        var flowCount: Int64 = 0
        var bytesIn: Int64 = 0
        var bytesOut: Int64 = 0
        if sqlite3_step(flowStmt) == SQLITE_ROW {
            flowCount = sqlite3_column_int64(flowStmt, 0)
            bytesIn = sqlite3_column_int64(flowStmt, 1)
            bytesOut = sqlite3_column_int64(flowStmt, 2)
        }

        let eventStmt = try prepareLocked("SELECT COUNT(*) FROM events;")
        defer { sqlite3_finalize(eventStmt) }
        let eventCount: Int64 = sqlite3_step(eventStmt) == SQLITE_ROW ? sqlite3_column_int64(eventStmt, 0) : 0
        return StoreTotals(flows: flowCount, events: eventCount, bytesIn: bytesIn, bytesOut: bytesOut)
    }
}
