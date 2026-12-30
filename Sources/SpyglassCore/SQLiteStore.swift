import Foundation
import SQLite3

public struct StoreTotals: Sendable, Equatable, Codable {
    public let flows: Int64
    public let events: Int64
    public let bytesIn: Int64
    public let bytesOut: Int64

    public init(flows: Int64 = 0, events: Int64 = 0, bytesIn: Int64 = 0, bytesOut: Int64 = 0) {
        self.flows = flows
        self.events = events
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
    }
}

public enum SQLiteStoreError: Error, LocalizedError {
    case openFailed(String)
    case executeFailed(String)
    case prepareFailed(String)

    public var errorDescription: String? {
        switch self {
        case .openFailed(let msg): return "SQLite open failed: \(msg)"
        case .executeFailed(let msg): return "SQLite execute failed: \(msg)"
        case .prepareFailed(let msg): return "SQLite prepare failed: \(msg)"
        }
    }
}

let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

enum SQLBindValue {
    case text(String)
    case int64(Int64)
    case double(Double)
}

/// Direct native SQLite3 WAL store supporting concurrent high-throughput batched writes
/// from the capture daemon and non-blocking live queries from the CLI and SwiftUI app.
public final class SQLiteStore: @unchecked Sendable {
    public let path: String
    let lock = NSLock()
    var dbHandle: OpaquePointer?
    var hasParentColumns: Bool = false
    private let readOnly: Bool

    public init(path: String, readOnly: Bool = false) throws {
        self.path = path
        self.readOnly = readOnly

        if !readOnly {
            try SpyglassPaths.ensureParentDirectory(for: path)
        }

        var handle: OpaquePointer?
        let flags: Int32 = readOnly
            ? (SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX)
            : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX)

        let resultCode = sqlite3_open_v2(path, &handle, flags, nil)
        guard resultCode == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "code \(resultCode)"
            if let openedHandle = handle { sqlite3_close(openedHandle) }
            throw SQLiteStoreError.openFailed(msg)
        }
        self.dbHandle = opened

        sqlite3_busy_timeout(opened, 5000)
        if !readOnly {
            try configureAndMigrateLocked()
            SpyglassPaths.alignDatabasePermissions(dbPath: path)
        }
        self.hasParentColumns = detectParentColumnsLocked()
    }

    deinit {
        lock.lock()
        if let handle = dbHandle {
            sqlite3_close(handle)
            dbHandle = nil
        }
        lock.unlock()
    }

    public func persist(flows: [FlowRecord], events: [RequestEvent], stats: CaptureStats?) throws {
        guard !readOnly else { return }
        lock.lock()
        defer { lock.unlock() }

        try execLocked("BEGIN IMMEDIATE;")
        do {
            if !flows.isEmpty { try upsertFlowsLocked(flows) }
            if !events.isEmpty { try insertEventsLocked(events) }
            if let captureStats = stats { try upsertStatsLocked(captureStats) }
            try execLocked("COMMIT;")
            SpyglassPaths.alignDatabasePermissions(dbPath: path)
        } catch {
            try? execLocked("ROLLBACK;")
            throw error
        }
    }

    public func clearAll() throws {
        guard !readOnly else { return }
        lock.lock()
        defer { lock.unlock() }
        try execLocked("BEGIN IMMEDIATE; DELETE FROM events; DELETE FROM flows; COMMIT;")
    }

    public func pruneOlderThan(cutoffTimestamp: Double) throws {
        guard !readOnly else { return }
        lock.lock()
        defer { lock.unlock() }
        try execLocked("BEGIN IMMEDIATE;")
        do {
            let delEvents = try prepareLocked("DELETE FROM events WHERE timestamp < ?;")
            defer { sqlite3_finalize(delEvents) }
            bindValues([.double(cutoffTimestamp)], to: delEvents)
            guard sqlite3_step(delEvents) == SQLITE_DONE else {
                throw SQLiteStoreError.executeFailed(lastErrorLocked())
            }

            let delFlows = try prepareLocked("DELETE FROM flows WHERE last_seen < ?;")
            defer { sqlite3_finalize(delFlows) }
            bindValues([.double(cutoffTimestamp)], to: delFlows)
            guard sqlite3_step(delFlows) == SQLITE_DONE else {
                throw SQLiteStoreError.executeFailed(lastErrorLocked())
            }
            try execLocked("COMMIT;")
        } catch {
            try? execLocked("ROLLBACK;")
            throw error
        }
    }

    public func databaseFileSizeBytes() -> Int64 {
        var total: Int64 = 0
        for suffix in ["", "-wal", "-shm"] {
            let filePath = path + suffix
            if let attrs = try? FileManager.default.attributesOfItem(atPath: filePath),
               let size = attrs[.size] as? NSNumber {
                total += size.int64Value
            }
        }
        return total
    }

    func bindValues(_ values: [SQLBindValue], to stmt: OpaquePointer) {
        for (idx, val) in values.enumerated() {
            let paramIndex = Int32(idx + 1)
            switch val {
            case .text(let str):
                sqlite3_bind_text(stmt, paramIndex, str, -1, sqliteTransient)
            case .int64(let num):
                sqlite3_bind_int64(stmt, paramIndex, num)
            case .double(let dbl):
                sqlite3_bind_double(stmt, paramIndex, dbl)
            }
        }
    }

    func colText(_ stmt: OpaquePointer, _ idx: Int32) -> String {
        guard let ptr = sqlite3_column_text(stmt, idx) else { return "" }
        return String(cString: ptr)
    }

    func prepareLocked(_ sql: String) throws -> OpaquePointer {
        guard let handle = dbHandle else {
            throw SQLiteStoreError.prepareFailed("database closed")
        }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(handle, sql, -1, &stmt, nil) == SQLITE_OK, let prepared = stmt else {
            throw SQLiteStoreError.prepareFailed(lastErrorLocked())
        }
        return prepared
    }

    func execLocked(_ sql: String) throws {
        guard let handle = dbHandle else {
            throw SQLiteStoreError.executeFailed("database closed")
        }
        var errPtr: UnsafeMutablePointer<CChar>?
        let resultCode = sqlite3_exec(handle, sql, nil, nil, &errPtr)
        if resultCode != SQLITE_OK {
            let msg = errPtr.map { String(cString: $0) } ?? lastErrorLocked()
            if let ptr = errPtr { sqlite3_free(ptr) }
            throw SQLiteStoreError.executeFailed(msg)
        }
    }

    func lastErrorLocked() -> String {
        guard let handle = dbHandle else { return "database closed" }
        return String(cString: sqlite3_errmsg(handle))
    }
}

private extension SQLiteStore {
    func configureAndMigrateLocked() throws {
        try execLocked("PRAGMA journal_mode=WAL;")
        try execLocked("PRAGMA synchronous=NORMAL;")
        try execLocked("PRAGMA temp_store=MEMORY;")
        try execLocked("PRAGMA cache_size=-16000;")
        try createTablesLocked()
        try migrateParentColumnsLocked()
        try createIndexesLocked()
    }

    func detectParentColumnsLocked() -> Bool {
        guard let stmt = try? prepareLocked("PRAGMA table_info(flows);") else { return false }
        defer { sqlite3_finalize(stmt) }
        while sqlite3_step(stmt) == SQLITE_ROW {
            if colText(stmt, 1) == "parent_pid" {
                return true
            }
        }
        return false
    }

    func migrateParentColumnsLocked() throws {
        if !detectParentColumnsLocked() {
            try execLocked("ALTER TABLE flows ADD COLUMN parent_pid INTEGER NOT NULL DEFAULT 0;")
            try execLocked("ALTER TABLE flows ADD COLUMN parent_process TEXT NOT NULL DEFAULT '';")
        }
    }

    func createTablesLocked() throws {
        try execLocked("""
            CREATE TABLE IF NOT EXISTS flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_key TEXT UNIQUE NOT NULL,
                session_id TEXT NOT NULL,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                direction TEXT NOT NULL,
                initial_direction TEXT NOT NULL,
                interface_name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                app_protocol TEXT NOT NULL,
                pid INTEGER NOT NULL,
                process_name TEXT NOT NULL,
                process_path TEXT NOT NULL,
                effective_pid INTEGER NOT NULL,
                effective_process TEXT NOT NULL,
                parent_pid INTEGER NOT NULL DEFAULT 0,
                parent_process TEXT NOT NULL DEFAULT '',
                local_ip TEXT NOT NULL,
                local_port INTEGER NOT NULL,
                remote_ip TEXT NOT NULL,
                remote_port INTEGER NOT NULL,
                domain TEXT NOT NULL DEFAULT '',
                bytes_in INTEGER NOT NULL DEFAULT 0,
                bytes_out INTEGER NOT NULL DEFAULT 0,
                packets_in INTEGER NOT NULL DEFAULT 0,
                packets_out INTEGER NOT NULL DEFAULT 0,
                tls_version TEXT NOT NULL DEFAULT '',
                tls_alpn TEXT NOT NULL DEFAULT '',
                http_method TEXT NOT NULL DEFAULT '',
                http_path TEXT NOT NULL DEFAULT '',
                http_status INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_key TEXT NOT NULL,
                timestamp REAL NOT NULL,
                direction TEXT NOT NULL,
                interface_name TEXT NOT NULL,
                pid INTEGER NOT NULL,
                process_name TEXT NOT NULL,
                effective_process TEXT NOT NULL,
                kind TEXT NOT NULL,
                app_protocol TEXT NOT NULL,
                local_endpoint TEXT NOT NULL,
                remote_endpoint TEXT NOT NULL,
                domain TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL DEFAULT '',
                details_json TEXT NOT NULL DEFAULT '{}',
                byte_length INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS capture_stats (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                session_id TEXT NOT NULL,
                started_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                recorder_pid INTEGER NOT NULL,
                packets_received INTEGER NOT NULL,
                packets_dropped_kernel INTEGER NOT NULL,
                packets_dropped_interface INTEGER NOT NULL,
                bytes_captured INTEGER NOT NULL,
                active_flows INTEGER NOT NULL,
                interface_spec TEXT NOT NULL,
                is_running INTEGER NOT NULL
            );
            """)
    }

    func createIndexesLocked() throws {
        try execLocked("""
            CREATE INDEX IF NOT EXISTS idx_flows_last_seen ON flows(last_seen DESC);
            CREATE INDEX IF NOT EXISTS idx_flows_process ON flows(process_name);
            CREATE INDEX IF NOT EXISTS idx_flows_domain ON flows(domain);
            CREATE INDEX IF NOT EXISTS idx_flows_remote ON flows(remote_ip);
            CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_events_flow_key ON events(flow_key);
            CREATE INDEX IF NOT EXISTS idx_events_process ON events(process_name);
            CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
            """)
    }

    func upsertFlowsLocked(_ flows: [FlowRecord]) throws {
        let sql = """
            INSERT INTO flows (
                flow_key, session_id, first_seen, last_seen, direction, initial_direction,
                interface_name, protocol, app_protocol, pid, process_name, process_path,
                effective_pid, effective_process, parent_pid, parent_process,
                local_ip, local_port, remote_ip, remote_port,
                domain, bytes_in, bytes_out, packets_in, packets_out,
                tls_version, tls_alpn, http_method, http_path, http_status, summary
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(flow_key) DO UPDATE SET
                last_seen = MAX(flows.last_seen, excluded.last_seen),
                direction = CASE
                    WHEN flows.direction = excluded.direction THEN flows.direction
                    ELSE 'both'
                END,
                app_protocol = excluded.app_protocol,
                process_path = CASE WHEN excluded.process_path != ''
                    THEN excluded.process_path ELSE flows.process_path END,
                effective_pid = CASE WHEN excluded.effective_pid > 0
                    THEN excluded.effective_pid ELSE flows.effective_pid END,
                effective_process = CASE WHEN excluded.effective_process != ''
                    THEN excluded.effective_process ELSE flows.effective_process END,
                parent_pid = CASE WHEN excluded.parent_pid > 0
                    THEN excluded.parent_pid ELSE flows.parent_pid END,
                parent_process = CASE WHEN excluded.parent_process != ''
                    THEN excluded.parent_process ELSE flows.parent_process END,
                domain = CASE WHEN excluded.domain != ''
                    THEN excluded.domain ELSE flows.domain END,
                bytes_in = flows.bytes_in + excluded.bytes_in,
                bytes_out = flows.bytes_out + excluded.bytes_out,
                packets_in = flows.packets_in + excluded.packets_in,
                packets_out = flows.packets_out + excluded.packets_out,
                tls_version = CASE WHEN excluded.tls_version != ''
                    THEN excluded.tls_version ELSE flows.tls_version END,
                tls_alpn = CASE WHEN excluded.tls_alpn != ''
                    THEN excluded.tls_alpn ELSE flows.tls_alpn END,
                http_method = CASE WHEN excluded.http_method != ''
                    THEN excluded.http_method ELSE flows.http_method END,
                http_path = CASE WHEN excluded.http_path != ''
                    THEN excluded.http_path ELSE flows.http_path END,
                http_status = CASE WHEN excluded.http_status > 0
                    THEN excluded.http_status ELSE flows.http_status END,
                summary = CASE WHEN excluded.summary != ''
                    THEN excluded.summary ELSE flows.summary END;
            """
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }

        for flow in flows {
            sqlite3_reset(stmt)
            sqlite3_clear_bindings(stmt)
            bindValues([
                .text(flow.flowKey), .text(flow.sessionId), .double(flow.firstSeen), .double(flow.lastSeen),
                .text(flow.direction), .text(flow.initialDirection), .text(flow.interfaceName),
                .text(flow.transportProtocol), .text(flow.appProtocol), .int64(Int64(flow.pid)),
                .text(flow.processName), .text(flow.processPath), .int64(Int64(flow.effectivePid)),
                .text(flow.effectiveProcess), .int64(Int64(flow.parentPid)), .text(flow.parentProcess),
                .text(flow.localIP), .int64(Int64(flow.localPort)),
                .text(flow.remoteIP), .int64(Int64(flow.remotePort)), .text(flow.domain),
                .int64(flow.bytesIn), .int64(flow.bytesOut), .int64(flow.packetsIn), .int64(flow.packetsOut),
                .text(flow.tlsVersion), .text(flow.tlsALPN), .text(flow.httpMethod),
                .text(flow.httpPath), .int64(Int64(flow.httpStatus)), .text(flow.summary)
            ], to: stmt)
            guard sqlite3_step(stmt) == SQLITE_DONE else {
                throw SQLiteStoreError.executeFailed(lastErrorLocked())
            }
        }
    }

    func insertEventsLocked(_ events: [RequestEvent]) throws {
        let sql = """
            INSERT INTO events (
                flow_key, timestamp, direction, interface_name, pid, process_name,
                effective_process, kind, app_protocol, local_endpoint, remote_endpoint,
                domain, summary, details_json, byte_length
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
            """
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }

        for event in events {
            sqlite3_reset(stmt)
            sqlite3_clear_bindings(stmt)
            bindValues([
                .text(event.flowKey), .double(event.timestamp), .text(event.direction),
                .text(event.interfaceName), .int64(Int64(event.pid)), .text(event.processName),
                .text(event.effectiveProcess), .text(event.kind), .text(event.appProtocol),
                .text(event.localEndpoint), .text(event.remoteEndpoint), .text(event.domain),
                .text(event.summary), .text(event.detailsJSON), .int64(event.byteLength)
            ], to: stmt)
            guard sqlite3_step(stmt) == SQLITE_DONE else {
                throw SQLiteStoreError.executeFailed(lastErrorLocked())
            }
        }
    }

    func upsertStatsLocked(_ stats: CaptureStats) throws {
        let sql = """
            INSERT INTO capture_stats (
                id, session_id, started_at, updated_at, recorder_pid,
                packets_received, packets_dropped_kernel, packets_dropped_interface,
                bytes_captured, active_flows, interface_spec, is_running
            ) VALUES (1,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
                session_id = excluded.session_id,
                started_at = excluded.started_at,
                updated_at = excluded.updated_at,
                recorder_pid = excluded.recorder_pid,
                packets_received = excluded.packets_received,
                packets_dropped_kernel = excluded.packets_dropped_kernel,
                packets_dropped_interface = excluded.packets_dropped_interface,
                bytes_captured = excluded.bytes_captured,
                active_flows = excluded.active_flows,
                interface_spec = excluded.interface_spec,
                is_running = excluded.is_running;
            """
        let stmt = try prepareLocked(sql)
        defer { sqlite3_finalize(stmt) }
        bindValues([
            .text(stats.sessionId), .double(stats.startedAt), .double(stats.updatedAt),
            .int64(Int64(stats.recorderPid)), .int64(stats.packetsReceived),
            .int64(stats.packetsDroppedKernel), .int64(stats.packetsDroppedInterface),
            .int64(stats.bytesCaptured), .int64(stats.activeFlows),
            .text(stats.interfaceSpec), .int64(stats.isRunning ? 1 : 0)
        ], to: stmt)
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw SQLiteStoreError.executeFailed(lastErrorLocked())
        }
    }
}
