import CSpyglass
import Foundation

public enum PacketDirection: String, Sendable, Codable, CaseIterable {
    case inbound = "in"
    case outbound = "out"
    case both = "both"
    case unknown = "unknown"

    public var symbol: String {
        switch self {
        case .outbound: return "↑"
        case .inbound: return "↓"
        case .both: return "⇅"
        case .unknown: return "·"
        }
    }
}

public enum TransportProtocol: Sendable, Hashable, Codable {
    case tcp
    case udp
    case icmp
    case icmpv6
    case other(UInt8)

    public var name: String {
        switch self {
        case .tcp: return "TCP"
        case .udp: return "UDP"
        case .icmp: return "ICMP"
        case .icmpv6: return "ICMPv6"
        case .other(let proto): return "IP(\(proto))"
        }
    }
}

public struct PktapMetadata: Sendable, Equatable {
    public let headerLength: Int
    public let innerDLT: UInt32
    public let interfaceName: String
    public let flags: UInt32
    public let direction: PacketDirection
    public let protocolFamily: UInt32
    public let framePreLength: Int
    public let pid: Int32
    public let processName: String
    public let effectivePid: Int32
    public let effectiveProcessName: String
    public let flowId: UInt32
    public let serviceClass: UInt32

    public var isNewFlow: Bool { (flags & 0x00004000) != 0 }
    public var isRetransmit: Bool { (flags & 0x00008000) != 0 }
    public var isKeepAlive: Bool { (flags & 0x00010000) != 0 }
}

public struct TCPFlags: OptionSet, Sendable, Hashable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let fin = TCPFlags(rawValue: 0x01)
    public static let syn = TCPFlags(rawValue: 0x02)
    public static let rst = TCPFlags(rawValue: 0x04)
    public static let psh = TCPFlags(rawValue: 0x08)
    public static let ack = TCPFlags(rawValue: 0x10)
    public static let urg = TCPFlags(rawValue: 0x20)

    public var label: String {
        var parts: [String] = []
        if contains(.syn) { parts.append("SYN") }
        if contains(.ack) { parts.append("ACK") }
        if contains(.fin) { parts.append("FIN") }
        if contains(.rst) { parts.append("RST") }
        if contains(.psh) { parts.append("PSH") }
        if contains(.urg) { parts.append("URG") }
        return parts.joined(separator: ",")
    }
}

public struct ParsedPacket: Sendable {
    public let timestamp: Double
    public let wireLength: Int
    public let capturedLength: Int
    public let interfaceName: String
    public let direction: PacketDirection
    public let pid: Int32
    public let processName: String
    public let effectivePid: Int32
    public let effectiveProcessName: String
    public let pktapFlowId: UInt32
    public let isRetransmit: Bool
    public let ipVersion: UInt8
    public let srcIP: String
    public let dstIP: String
    public let transport: TransportProtocol
    public let srcPort: UInt16
    public let dstPort: UInt16
    public let tcpFlags: TCPFlags
    public let icmpType: UInt8
    public let icmpCode: UInt8
    public let payload: Data

    public var localIP: String {
        direction == .inbound ? dstIP : srcIP
    }

    public var localPort: UInt16 {
        direction == .inbound ? dstPort : srcPort
    }

    public var remoteIP: String {
        direction == .inbound ? srcIP : dstIP
    }

    public var remotePort: UInt16 {
        direction == .inbound ? srcPort : dstPort
    }
}

public struct FlowRecord: Identifiable, Hashable, Sendable, Codable {
    public let id: Int64
    public let flowKey: String
    public let sessionId: String
    public let firstSeen: Double
    public let lastSeen: Double
    public let direction: String
    public let initialDirection: String
    public let interfaceName: String
    public let transportProtocol: String
    public let appProtocol: String
    public let pid: Int32
    public let processName: String
    public let processPath: String
    public let effectivePid: Int32
    public let effectiveProcess: String
    public let parentPid: Int32
    public let parentProcess: String
    public let localIP: String
    public let localPort: Int
    public let remoteIP: String
    public let remotePort: Int
    public let domain: String
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let packetsIn: Int64
    public let packetsOut: Int64
    public let tlsVersion: String
    public let tlsALPN: String
    public let httpMethod: String
    public let httpPath: String
    public let httpStatus: Int
    public let summary: String

    public var totalBytes: Int64 { bytesIn + bytesOut }
    public var totalPackets: Int64 { packetsIn + packetsOut }
    public var durationSeconds: Double { max(0, lastSeen - firstSeen) }

    public var displayApp: String {
        if !effectiveProcess.isEmpty && effectiveProcess != processName {
            return "\(effectiveProcess) (\(processName))"
        }
        return processName.isEmpty ? "kernel" : processName
    }

    public var lineageLabel: String {
        if !parentProcess.isEmpty && parentPid > 1 {
            return "\(processName) ← \(parentProcess) (\(parentPid))"
        }
        return processName
    }

    public var displayHost: String {
        if !domain.isEmpty {
            return remotePort > 0 ? "\(domain):\(remotePort)" : domain
        }
        return remotePort > 0 ? "\(remoteIP):\(remotePort)" : remoteIP
    }

    public var directionSymbol: String {
        switch direction {
        case "out": return "↑"
        case "in": return "↓"
        case "both": return initialDirection == "in" ? "↓⇅" : "↑⇅"
        default: return "·"
        }
    }
}

public struct RequestEvent: Identifiable, Hashable, Sendable, Codable {
    public let id: Int64
    public let flowKey: String
    public let timestamp: Double
    public let direction: String
    public let interfaceName: String
    public let pid: Int32
    public let processName: String
    public let effectiveProcess: String
    public let kind: String
    public let appProtocol: String
    public let localEndpoint: String
    public let remoteEndpoint: String
    public let domain: String
    public let summary: String
    public let detailsJSON: String
    public let byteLength: Int64

    public var displayApp: String {
        if !effectiveProcess.isEmpty && effectiveProcess != processName {
            return "\(effectiveProcess) (\(processName))"
        }
        return processName.isEmpty ? "kernel" : processName
    }
}

public struct CaptureStats: Sendable, Codable, Equatable {
    public let sessionId: String
    public let startedAt: Double
    public let updatedAt: Double
    public let recorderPid: Int32
    public let packetsReceived: Int64
    public let packetsDroppedKernel: Int64
    public let packetsDroppedInterface: Int64
    public let bytesCaptured: Int64
    public let activeFlows: Int64
    public let interfaceSpec: String
    public let isRunning: Bool

    public var isAlive: Bool {
        guard isRunning else { return false }
        return Date().timeIntervalSince1970 - updatedAt < 5.0
    }
}

public struct AppSummary: Identifiable, Hashable, Sendable, Codable {
    public var id: String { processName }
    public let processName: String
    public let processPath: String
    public let flowCount: Int64
    public let distinctPids: Int64
    public let uniqueDomains: Int64
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let lastSeen: Double

    public var totalBytes: Int64 { bytesIn + bytesOut }
}

public struct DomainSummary: Identifiable, Hashable, Sendable, Codable {
    public var id: String { domain }
    public let domain: String
    public let flowCount: Int64
    public let appCount: Int64
    public let topApp: String
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let lastSeen: Double

    public var totalBytes: Int64 { bytesIn + bytesOut }
}

public struct TrafficBucket: Identifiable, Hashable, Sendable, Codable {
    public var id: Double { timestamp }
    public let timestamp: Double
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let flowCount: Int64
}

public enum FlowSortOrder: String, CaseIterable, Sendable, Codable {
    case latest = "last_seen"
    case totalBytes = "total_bytes"
    case bytesOut = "bytes_out"
    case bytesIn = "bytes_in"
    case packets = "packets"

    public var label: String {
        switch self {
        case .latest: return "Recent"
        case .totalBytes: return "Total Bytes"
        case .bytesOut: return "Uploaded"
        case .bytesIn: return "Downloaded"
        case .packets: return "Packets"
        }
    }
}

public struct QueryFilter: Sendable, Equatable {
    public var search: String
    public var direction: String?
    public var appProtocol: String?
    public var processName: String?
    public var domain: String?
    public var interfaceName: String?
    public var eventKind: String?
    public var sinceTimestamp: Double?
    public var hideKernel: Bool
    public var hideLoopback: Bool
    public var sortBy: FlowSortOrder
    public var limit: Int

    public init(
        search: String = "",
        direction: String? = nil,
        appProtocol: String? = nil,
        processName: String? = nil,
        domain: String? = nil,
        interfaceName: String? = nil,
        eventKind: String? = nil,
        sinceTimestamp: Double? = nil,
        hideKernel: Bool = false,
        hideLoopback: Bool = false,
        sortBy: FlowSortOrder = .latest,
        limit: Int = 500
    ) {
        self.search = search
        self.direction = direction
        self.appProtocol = appProtocol
        self.processName = processName
        self.domain = domain
        self.interfaceName = interfaceName
        self.eventKind = eventKind
        self.sinceTimestamp = sinceTimestamp
        self.hideKernel = hideKernel
        self.hideLoopback = hideLoopback
        self.sortBy = sortBy
        self.limit = limit
    }
}

public enum SpyglassPaths {
    public static func invokingUserInfo() -> (home: String, uid: UInt32, gid: UInt32) {
        var buf = [CChar](repeating: 0, count: 1024)
        var uid: UInt32 = 0
        var gid: UInt32 = 0
        if spyglass_invoking_user_home(&buf, buf.count, &uid, &gid) {
            let home = decodeCString(buf)
            if !home.isEmpty {
                return (home, uid, gid)
            }
        }
        return (NSHomeDirectory(), getuid(), getgid())
    }

    public static func dataDirectory() -> String {
        let info = invokingUserInfo()
        return "\(info.home)/Library/Application Support/Spyglass"
    }

    public static func agentSymlinkPath() -> String {
        let info = invokingUserInfo()
        return "\(info.home)/.spyglass"
    }

    public static func defaultDatabasePath() -> String {
        "\(dataDirectory())/spyglass.sqlite"
    }

    public static func eventsLogPath(beside dbPath: String = defaultDatabasePath()) -> String {
        let dir = URL(fileURLWithPath: dbPath).deletingLastPathComponent().path
        return "\(dir)/events.jsonl"
    }

    public static func summaryReportPath(beside dbPath: String = defaultDatabasePath()) -> String {
        let dir = URL(fileURLWithPath: dbPath).deletingLastPathComponent().path
        return "\(dir)/summary.json"
    }

    /// Creates `~/.spyglass -> ~/Library/Application Support/Spyglass` so AI agents and scripts
    /// can access logs through a short, space-free path.
    public static func ensureAgentSymlink() {
        let target = dataDirectory()
        let link = agentSymlinkPath()
        let manager = FileManager.default
        try? manager.createDirectory(atPath: target, withIntermediateDirectories: true)
        alignOwnershipIfRunningUnderSudo(path: target)

        var linkStat = stat()
        if lstat(link, &linkStat) == 0 {
            return
        }
        try? manager.createSymbolicLink(atPath: link, withDestinationPath: target)
        if geteuid() == 0, getenv("SUDO_UID") != nil {
            let info = invokingUserInfo()
            _ = lchown(link, uid_t(info.uid), gid_t(info.gid))
        }
    }

    public static func ensureParentDirectory(for filePath: String) throws {
        let url = URL(fileURLWithPath: filePath)
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        alignOwnershipIfRunningUnderSudo(path: dir.path)
        if dir.path == dataDirectory() {
            ensureAgentSymlink()
        }
    }

    public static func alignFileOwnershipAndMode(path: String, mode: mode_t = 0o644) {
        guard FileManager.default.fileExists(atPath: path) else { return }
        _ = chmod(path, mode)
        alignOwnershipIfRunningUnderSudo(path: path)
    }

    /// When recording with `sudo`, align DB directory/file ownership to the invoking user so
    /// the unprivileged SwiftUI app and CLI queries can open SQLite WAL without permission errors.
    public static func alignOwnershipIfRunningUnderSudo(path: String) {
        guard geteuid() == 0 else { return }
        guard getenv("SUDO_UID") != nil else { return }
        let info = invokingUserInfo()
        _ = chown(path, uid_t(info.uid), gid_t(info.gid))
    }

    public static func alignDatabasePermissions(dbPath: String) {
        guard geteuid() == 0 else { return }
        guard getenv("SUDO_UID") != nil else { return }
        let info = invokingUserInfo()
        for suffix in ["", "-wal", "-shm"] {
            let filePath = dbPath + suffix
            if FileManager.default.fileExists(atPath: filePath) {
                _ = chown(filePath, uid_t(info.uid), gid_t(info.gid))
                _ = chmod(filePath, 0o664)
            }
        }
    }

    private static func decodeCString(_ buf: [CChar]) -> String {
        let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }
}

public enum ByteFormatting {
    public static func format(_ bytes: Int64) -> String {
        if bytes < 1024 { return "\(bytes) B" }
        let kb = Double(bytes) / 1024.0
        if kb < 1024 { return String(format: "%.1f KB", kb) }
        let mb = kb / 1024.0
        if mb < 1024 { return String(format: "%.1f MB", mb) }
        let gb = mb / 1024.0
        return String(format: "%.2f GB", gb)
    }
}
