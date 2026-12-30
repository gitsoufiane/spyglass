import Foundation
import SQLite3

public extension SQLiteStore {
    func fetchFlows(filter: QueryFilter = QueryFilter()) throws -> [FlowRecord] {
        lock.lock()
        defer { lock.unlock() }

        var clauses: [String] = []
        var bindings: [SQLBindValue] = []
        appendCommonFlowClauses(filter: filter, clauses: &clauses, bindings: &bindings)

        let whereSQL = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
        let orderSQL = orderByClause(for: filter.sortBy)
        let sql = """
            SELECT \(flowSelectColumns())
            FROM flows
            \(whereSQL)
            ORDER BY \(orderSQL)
            LIMIT ?;
            """
        bindings.append(.int64(Int64(max(1, filter.limit))))

        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        bindValues(bindings, to: stmt)

        var rows: [FlowRecord] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            rows.append(readFlowRow(stmt))
        }
        return rows
    }

    func fetchFlow(byIdOrKey identifier: String) throws -> FlowRecord? {
        lock.lock()
        defer { lock.unlock() }

        let sql = """
            SELECT \(flowSelectColumns())
            FROM flows
            WHERE id = ? OR flow_key = ?
            LIMIT 1;
            """
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        let numericId = Int64(identifier) ?? -1
        bindValues([.int64(numericId), .text(identifier)], to: stmt)
        return sqlite3_step(stmt) == SQLITE_ROW ? readFlowRow(stmt) : nil
    }

    func fetchEvents(filter: QueryFilter = QueryFilter()) throws -> [RequestEvent] {
        lock.lock()
        defer { lock.unlock() }

        var clauses: [String] = []
        var bindings: [SQLBindValue] = []
        appendCommonEventClauses(filter: filter, clauses: &clauses, bindings: &bindings)

        let whereSQL = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
        let sql = """
            SELECT id, flow_key, timestamp, direction, interface_name, pid, process_name,
                   effective_process, kind, app_protocol, local_endpoint, remote_endpoint,
                   domain, summary, details_json, byte_length
            FROM events
            \(whereSQL)
            ORDER BY timestamp DESC, id DESC
            LIMIT ?;
            """
        bindings.append(.int64(Int64(max(1, filter.limit))))

        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        bindValues(bindings, to: stmt)

        var rows: [RequestEvent] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            rows.append(readEventRow(stmt))
        }
        return rows
    }

    func fetchEvents(forFlowKey flowKey: String, limit: Int = 200) throws -> [RequestEvent] {
        lock.lock()
        defer { lock.unlock() }

        let sql = """
            SELECT id, flow_key, timestamp, direction, interface_name, pid, process_name,
                   effective_process, kind, app_protocol, local_endpoint, remote_endpoint,
                   domain, summary, details_json, byte_length
            FROM events
            WHERE flow_key = ?
            ORDER BY timestamp ASC, id ASC
            LIMIT ?;
            """
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        bindValues([.text(flowKey), .int64(Int64(max(1, limit)))], to: stmt)

        var rows: [RequestEvent] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            rows.append(readEventRow(stmt))
        }
        return rows
    }
}

private extension SQLiteStore {
    func flowSelectColumns() -> String {
        let parentCols = hasParentColumns ? "parent_pid, parent_process" : "0, ''"
        return """
            id, flow_key, session_id, first_seen, last_seen, direction, initial_direction,
            interface_name, protocol, app_protocol, pid, process_name, process_path,
            effective_pid, effective_process, \(parentCols), local_ip, local_port,
            remote_ip, remote_port, domain, bytes_in, bytes_out, packets_in, packets_out,
            tls_version, tls_alpn, http_method, http_path, http_status, summary
            """
    }

    func orderByClause(for sort: FlowSortOrder) -> String {
        switch sort {
        case .latest: return "last_seen DESC"
        case .totalBytes: return "(bytes_in + bytes_out) DESC, last_seen DESC"
        case .bytesOut: return "bytes_out DESC, last_seen DESC"
        case .bytesIn: return "bytes_in DESC, last_seen DESC"
        case .packets: return "(packets_in + packets_out) DESC, last_seen DESC"
        }
    }

    func appendCommonFlowClauses(
        filter: QueryFilter,
        clauses: inout [String],
        bindings: inout [SQLBindValue]
    ) {
        appendSharedClauses(filter: filter, timeColumn: "last_seen", clauses: &clauses, bindings: &bindings)
        if let direction = filter.direction, !direction.isEmpty {
            clauses.append("(initial_direction = ? OR direction = ?)")
            bindings.append(.text(direction))
            bindings.append(.text(direction))
        }
        let query = filter.search.trimmingCharacters(in: .whitespacesAndNewlines)
        if !query.isEmpty {
            let pattern = "%\(query)%"
            var fields = [
                "process_name LIKE ?", "effective_process LIKE ?", "domain LIKE ?",
                "remote_ip LIKE ?", "CAST(remote_port AS TEXT) LIKE ?",
                "summary LIKE ?", "process_path LIKE ?"
            ]
            if hasParentColumns { fields.append("parent_process LIKE ?") }
            clauses.append("(\(fields.joined(separator: " OR ")))")
            for _ in fields { bindings.append(.text(pattern)) }
        }
    }

    func appendCommonEventClauses(
        filter: QueryFilter,
        clauses: inout [String],
        bindings: inout [SQLBindValue]
    ) {
        appendSharedClauses(filter: filter, timeColumn: "timestamp", clauses: &clauses, bindings: &bindings)
        if let direction = filter.direction, !direction.isEmpty {
            clauses.append("direction = ?")
            bindings.append(.text(direction))
        }
        if let eventKind = filter.eventKind, !eventKind.isEmpty {
            clauses.append("kind = ?")
            bindings.append(.text(eventKind))
        }
        let query = filter.search.trimmingCharacters(in: .whitespacesAndNewlines)
        if !query.isEmpty {
            let pattern = "%\(query)%"
            let fields = [
                "process_name LIKE ?", "effective_process LIKE ?", "domain LIKE ?",
                "remote_endpoint LIKE ?", "summary LIKE ?", "details_json LIKE ?"
            ]
            clauses.append("(\(fields.joined(separator: " OR ")))")
            for _ in fields { bindings.append(.text(pattern)) }
        }
    }

    func appendSharedClauses(
        filter: QueryFilter,
        timeColumn: String,
        clauses: inout [String],
        bindings: inout [SQLBindValue]
    ) {
        if filter.hideKernel {
            clauses.append("pid > 0")
        }
        if filter.hideLoopback {
            clauses.append("interface_name != 'lo0'")
        }
        if let appProtocol = filter.appProtocol, !appProtocol.isEmpty {
            clauses.append("app_protocol = ?")
            bindings.append(.text(appProtocol))
        }
        if let processName = filter.processName, !processName.isEmpty {
            clauses.append("(process_name = ? OR effective_process = ?)")
            bindings.append(.text(processName))
            bindings.append(.text(processName))
        }
        if let domain = filter.domain, !domain.isEmpty {
            clauses.append("domain = ?")
            bindings.append(.text(domain))
        }
        if let iface = filter.interfaceName, !iface.isEmpty {
            clauses.append("interface_name = ?")
            bindings.append(.text(iface))
        }
        if let since = filter.sinceTimestamp {
            clauses.append("\(timeColumn) >= ?")
            bindings.append(.double(since))
        }
    }

    func readFlowRow(_ stmt: OpaquePointer) -> FlowRecord {
        FlowRecord(
            id: sqlite3_column_int64(stmt, 0),
            flowKey: colText(stmt, 1),
            sessionId: colText(stmt, 2),
            firstSeen: sqlite3_column_double(stmt, 3),
            lastSeen: sqlite3_column_double(stmt, 4),
            direction: colText(stmt, 5),
            initialDirection: colText(stmt, 6),
            interfaceName: colText(stmt, 7),
            transportProtocol: colText(stmt, 8),
            appProtocol: colText(stmt, 9),
            pid: Int32(sqlite3_column_int(stmt, 10)),
            processName: colText(stmt, 11),
            processPath: colText(stmt, 12),
            effectivePid: Int32(sqlite3_column_int(stmt, 13)),
            effectiveProcess: colText(stmt, 14),
            parentPid: Int32(sqlite3_column_int(stmt, 15)),
            parentProcess: colText(stmt, 16),
            localIP: colText(stmt, 17),
            localPort: Int(sqlite3_column_int(stmt, 18)),
            remoteIP: colText(stmt, 19),
            remotePort: Int(sqlite3_column_int(stmt, 20)),
            domain: colText(stmt, 21),
            bytesIn: sqlite3_column_int64(stmt, 22),
            bytesOut: sqlite3_column_int64(stmt, 23),
            packetsIn: sqlite3_column_int64(stmt, 24),
            packetsOut: sqlite3_column_int64(stmt, 25),
            tlsVersion: colText(stmt, 26),
            tlsALPN: colText(stmt, 27),
            httpMethod: colText(stmt, 28),
            httpPath: colText(stmt, 29),
            httpStatus: Int(sqlite3_column_int(stmt, 30)),
            summary: colText(stmt, 31)
        )
    }

    func readEventRow(_ stmt: OpaquePointer) -> RequestEvent {
        RequestEvent(
            id: sqlite3_column_int64(stmt, 0),
            flowKey: colText(stmt, 1),
            timestamp: sqlite3_column_double(stmt, 2),
            direction: colText(stmt, 3),
            interfaceName: colText(stmt, 4),
            pid: Int32(sqlite3_column_int(stmt, 5)),
            processName: colText(stmt, 6),
            effectiveProcess: colText(stmt, 7),
            kind: colText(stmt, 8),
            appProtocol: colText(stmt, 9),
            localEndpoint: colText(stmt, 10),
            remoteEndpoint: colText(stmt, 11),
            domain: colText(stmt, 12),
            summary: colText(stmt, 13),
            detailsJSON: colText(stmt, 14),
            byteLength: sqlite3_column_int64(stmt, 15)
        )
    }
}
