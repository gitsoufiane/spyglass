import Foundation
import SpyglassCore

struct CLIOptions {
    var command: String = "help"
    var positional: [String] = []
    var databasePath: String = SpyglassPaths.defaultDatabasePath()
    var interfaceSpec: String = "pktap,all"
    var pcapngPath: String?
    var bpfFilter: String?
    var bufferMB: Int = 16
    var durationSeconds: Double?
    var quiet: Bool = false
    var jsonOutput: Bool = false
    var appFilter: String?
    var domainFilter: String?
    var directionFilter: String?
    var protocolFilter: String?
    var interfaceFilter: String?
    var kindFilter: String?
    var searchFilter: String = ""
    var hideKernel: Bool = false
    var hideLoopback: Bool = false
    var noCodesign: Bool = false
    var skillDir: String?
    var sinceMinutes: Double?
    var keepHours: Int = 24
    var sortBy: FlowSortOrder = .latest
    var limit: Int = 50

    func makeQueryFilter() -> QueryFilter {
        let sinceTs = sinceMinutes.map { Date().timeIntervalSince1970 - ($0 * 60.0) }
        return QueryFilter(
            search: searchFilter,
            direction: directionFilter,
            appProtocol: protocolFilter,
            processName: appFilter,
            domain: domainFilter,
            interfaceName: interfaceFilter,
            eventKind: kindFilter,
            sinceTimestamp: sinceTs,
            hideKernel: hideKernel,
            hideLoopback: hideLoopback,
            sortBy: sortBy,
            limit: limit
        )
    }
}

enum CLIParser {
    static func parse(_ args: [String]) -> CLIOptions {
        var opts = CLIOptions()
        guard args.count >= 2 else { return opts }
        opts.command = args[1]

        var idx = 2
        while idx < args.count {
            let arg = args[idx]
            if let consumed = applyFlag(arg, args: args, index: idx, opts: &opts) {
                idx += consumed
            } else {
                opts.positional.append(arg)
                idx += 1
            }
        }
        return opts
    }

    private static func applyFlag(
        _ arg: String,
        args: [String],
        index: Int,
        opts: inout CLIOptions
    ) -> Int? {
        switch arg {
        case "--quiet", "-q":
            opts.quiet = true
            return 1
        case "--json":
            opts.jsonOutput = true
            return 1
        case "--hide-kernel":
            opts.hideKernel = true
            return 1
        case "--hide-loopback":
            opts.hideLoopback = true
            return 1
        case "--no-codesign":
            opts.noCodesign = true
            return 1
        case "--help", "-h":
            opts.command = "help"
            return 1
        default:
            return applyValueFlag(arg, nextValue: index + 1 < args.count ? args[index + 1] : nil, opts: &opts)
        }
    }

    private static func applyValueFlag(_ arg: String, nextValue: String?, opts: inout CLIOptions) -> Int? {
        guard let value = nextValue else { return nil }
        if applyRecordFlag(arg, value: value, opts: &opts) { return 2 }
        if applyQueryFlag(arg, value: value, opts: &opts) { return 2 }
        return nil
    }

    private static func applyRecordFlag(_ arg: String, value: String, opts: inout CLIOptions) -> Bool {
        switch arg {
        case "--db": opts.databasePath = (value as NSString).expandingTildeInPath
        case "--interface", "-i": opts.interfaceSpec = value
        case "--pcapng": opts.pcapngPath = (value as NSString).expandingTildeInPath
        case "--filter": opts.bpfFilter = value
        case "--buffer-mb": opts.bufferMB = max(1, min(128, Int(value) ?? 16))
        case "--duration", "-d": opts.durationSeconds = Double(value)
        case "--keep-hours": opts.keepHours = max(1, Int(value) ?? 24)
        default: return false
        }
        return true
    }

    private static let sortMap: [String: FlowSortOrder] = [
        "bytes": .totalBytes, "total": .totalBytes,
        "out": .bytesOut, "upload": .bytesOut,
        "in": .bytesIn, "download": .bytesIn,
        "packets": .packets, "pkts": .packets
    ]

    private static func applyQueryFlag(_ arg: String, value: String, opts: inout CLIOptions) -> Bool {
        switch arg {
        case "--app": opts.appFilter = value
        case "--domain": opts.domainFilter = value
        case "--dir": opts.directionFilter = value
        case "--proto": opts.protocolFilter = value
        case "--iface": opts.interfaceFilter = value
        case "--kind": opts.kindFilter = value
        case "--search", "-s": opts.searchFilter = value
        case "--since-min": opts.sinceMinutes = Double(value)
        case "--skill-dir": opts.skillDir = (value as NSString).expandingTildeInPath
        case "--sort": opts.sortBy = sortMap[value.lowercased()] ?? .latest
        case "--limit", "-n": opts.limit = max(1, Int(value) ?? 50)
        default: return false
        }
        return true
    }
}

enum CLIFormatter {
    static func formatTime(_ timestamp: Double) -> String {
        let date = Date(timeIntervalSince1970: timestamp)
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss.SSS"
        return formatter.string(from: date)
    }

    static func pad(_ text: String, width: Int) -> String {
        if text.count > width {
            return String(text.prefix(max(1, width - 1))) + "…"
        }
        return text + String(repeating: " ", count: width - text.count)
    }

    static func printJSON<T: Encodable>(_ value: T) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(value), let text = String(data: data, encoding: .utf8) {
            print(text)
        }
    }

    static func prettyJSON(_ raw: String) -> String {
        guard let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data),
              let pretty = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
              let text = String(data: pretty, encoding: .utf8) else {
            return raw
        }
        return text
    }
}
