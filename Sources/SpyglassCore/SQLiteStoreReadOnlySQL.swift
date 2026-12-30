import Foundation
import SQLite3

public enum SQLCellValue: Sendable, Codable, Equatable {
    case null
    case integer(Int64)
    case real(Double)
    case text(String)

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case .integer(let val): try container.encode(val)
        case .real(let val): try container.encode(val)
        case .text(let val): try container.encode(val)
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let val = try? container.decode(Int64.self) {
            self = .integer(val)
        } else if let val = try? container.decode(Double.self) {
            self = .real(val)
        } else {
            self = .text(try container.decode(String.self))
        }
    }

    public var displayText: String {
        switch self {
        case .null: return "NULL"
        case .integer(let val): return "\(val)"
        case .real(let val): return String(format: "%.3f", val)
        case .text(let val): return val
        }
    }
}

public struct SQLQueryResult: Sendable, Codable {
    public let columns: [String]
    public let rows: [[String: SQLCellValue]]
    public let rowCount: Int
    public let truncated: Bool
}

public struct TableColumnInfo: Sendable, Codable, Equatable {
    public let name: String
    public let type: String
}

public struct TableSchemaInfo: Sendable, Codable, Equatable {
    public let table: String
    public let columns: [TableColumnInfo]
}

public extension SQLiteStore {
    /// Executes a single strictly read-only SQL query (`SELECT`, `WITH`, `EXPLAIN`, or `PRAGMA`)
    /// so AI agents and scripts can run ad-hoc analytics without ever mutating the database.
    func executeReadOnlySQL(_ rawSQL: String, maxRows: Int = 200) throws -> SQLQueryResult {
        let cleaned = try Self.validateReadOnlySQL(rawSQL)
        lock.lock()
        defer { lock.unlock() }

        let stmt = try prepareLocked(cleaned)
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_stmt_readonly(stmt) != 0 else {
            throw SQLiteStoreError.executeFailed("only read-only SELECT/WITH/PRAGMA statements are allowed")
        }

        let colCount = Int(sqlite3_column_count(stmt))
        var columns: [String] = []
        columns.reserveCapacity(colCount)
        for idx in 0..<colCount {
            let name = sqlite3_column_name(stmt, Int32(idx)).map { String(cString: $0) } ?? "col\(idx)"
            columns.append(name)
        }

        var rows: [[String: SQLCellValue]] = []
        var truncated = false
        let limit = max(1, min(maxRows, 2000))

        while true {
            let stepCode = sqlite3_step(stmt)
            if stepCode == SQLITE_DONE { break }
            guard stepCode == SQLITE_ROW else {
                throw SQLiteStoreError.executeFailed(lastErrorLocked())
            }
            if rows.count >= limit {
                truncated = true
                break
            }
            var row: [String: SQLCellValue] = [:]
            for idx in 0..<colCount {
                row[columns[idx]] = readCellValue(stmt, column: Int32(idx))
            }
            rows.append(row)
        }

        return SQLQueryResult(columns: columns, rows: rows, rowCount: rows.count, truncated: truncated)
    }

    func fetchSchema() throws -> [TableSchemaInfo] {
        lock.lock()
        defer { lock.unlock() }

        var schemas: [TableSchemaInfo] = []
        for table in ["flows", "events", "capture_stats"] {
            let stmt = try prepareLocked("PRAGMA table_info(\(table));")
            defer { sqlite3_finalize(stmt) }
            var cols: [TableColumnInfo] = []
            while sqlite3_step(stmt) == SQLITE_ROW {
                cols.append(TableColumnInfo(name: colText(stmt, 1), type: colText(stmt, 2)))
            }
            if !cols.isEmpty {
                schemas.append(TableSchemaInfo(table: table, columns: cols))
            }
        }
        return schemas
    }

    static func validateReadOnlySQL(_ rawSQL: String) throws -> String {
        var trimmed = rawSQL.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix(";") {
            trimmed.removeLast()
            trimmed = trimmed.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !trimmed.isEmpty else {
            throw SQLiteStoreError.executeFailed("SQL query is empty")
        }
        if containsUnquotedSemicolon(trimmed) {
            throw SQLiteStoreError.executeFailed("multiple SQL statements are not allowed")
        }
        let firstWord = trimmed.split(whereSeparator: { $0.isWhitespace }).first?.uppercased() ?? ""
        let allowed: Set<String> = ["SELECT", "WITH", "EXPLAIN", "PRAGMA"]
        guard allowed.contains(firstWord) else {
            throw SQLiteStoreError.executeFailed("only read-only SELECT/WITH/PRAGMA statements are allowed")
        }
        return trimmed
    }

    private static func containsUnquotedSemicolon(_ sql: String) -> Bool {
        var inSingle = false
        var inDouble = false
        for ch in sql {
            if ch == "'" && !inDouble { inSingle.toggle() } else if ch == "\"" && !inSingle { inDouble.toggle() } else if ch == ";" && !inSingle && !inDouble {
                return true
            }
        }
        return false
    }

    private func readCellValue(_ stmt: OpaquePointer, column: Int32) -> SQLCellValue {
        switch sqlite3_column_type(stmt, column) {
        case SQLITE_NULL:
            return .null
        case SQLITE_INTEGER:
            return .integer(sqlite3_column_int64(stmt, column))
        case SQLITE_FLOAT:
            return .real(sqlite3_column_double(stmt, column))
        default:
            return .text(colText(stmt, column))
        }
    }
}
