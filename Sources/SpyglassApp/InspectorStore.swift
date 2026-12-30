import AppKit
import Foundation
import SpyglassCore
import Observation

enum InspectorMode: String, CaseIterable, Identifiable {
    case flows = "Flows"
    case events = "Events"
    case apps = "Apps"
    case domains = "Domains"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .flows: return "arrow.left.arrow.right"
        case .events: return "list.bullet.rectangle"
        case .apps: return "square.grid.2x2"
        case .domains: return "globe"
        }
    }
}

enum TimeRangeOption: String, CaseIterable, Identifiable {
    case oneMin = "1m"
    case fiveMin = "5m"
    case fifteenMin = "15m"
    case oneHour = "1h"
    case all = "All"

    var id: String { rawValue }

    var lookbackSeconds: Double? {
        switch self {
        case .oneMin: return 60
        case .fiveMin: return 300
        case .fifteenMin: return 900
        case .oneHour: return 3600
        case .all: return nil
        }
    }

    var bucketSeconds: Int {
        switch self {
        case .oneMin: return 2
        case .fiveMin: return 10
        case .fifteenMin: return 20
        case .oneHour: return 60
        case .all: return 60
        }
    }
}

@MainActor
@Observable
final class InspectorStore {
    let databasePath: String

    var mode: InspectorMode = .flows
    var timeRange: TimeRangeOption = .all
    var searchText: String = ""
    var selectedDirection: String?
    var selectedProtocol: String?
    var selectedApp: String?
    var selectedDomain: String?
    var selectedInterface: String?
    var selectedEventKind: String?
    var hideKernel: Bool = true
    var hideLoopback: Bool = false
    var sortBy: FlowSortOrder = .latest
    var autoRefresh: Bool = true

    var flows: [FlowRecord] = []
    var events: [RequestEvent] = []
    var topApps: [AppSummary] = []
    var topDomains: [DomainSummary] = []
    var timeline: [TrafficBucket] = []
    var availableInterfaces: [String] = []
    var captureStats: CaptureStats?
    var totals = StoreTotals()
    var dbFileSizeBytes: Int64 = 0

    var bytesInPerSec: Double = 0
    var bytesOutPerSec: Double = 0
    var packetsPerSec: Double = 0

    var selectedFlowId: FlowRecord.ID?
    var selectedEventId: RequestEvent.ID?
    var selectedFlowEvents: [RequestEvent] = []
    var isPiSkillInstalled: Bool = false
    var statusMessage: String?
    var lastError: String?

    private struct RateSample {
        let time: Double
        let bytesIn: Int64
        let bytesOut: Int64
        let packets: Int64
    }

    private var refreshTask: Task<Void, Never>?
    private var previousSample: RateSample?

    init(databasePath: String = InspectorStore.resolveInitialDatabasePath()) {
        self.databasePath = databasePath
        self.isPiSkillInstalled = FileManager.default.fileExists(atPath: Self.defaultPiSkillPath())
    }

    var selectedFlow: FlowRecord? {
        guard let targetId = selectedFlowId else { return nil }
        return flows.first { $0.id == targetId }
    }

    var selectedEvent: RequestEvent? {
        guard let targetId = selectedEventId else { return nil }
        return events.first { $0.id == targetId }
    }

    var hasActiveFilters: Bool {
        !searchText.isEmpty || selectedDirection != nil || selectedProtocol != nil
            || selectedApp != nil || selectedDomain != nil || selectedInterface != nil
            || selectedEventKind != nil || timeRange != .all
    }

    var filteredApps: [AppSummary] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return topApps }
        return topApps.filter {
            $0.processName.lowercased().contains(query) || $0.processPath.lowercased().contains(query)
        }
    }

    var filteredDomains: [DomainSummary] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return topDomains }
        return topDomains.filter {
            $0.domain.lowercased().contains(query) || $0.topApp.lowercased().contains(query)
        }
    }

    func startPolling() {
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                if self.autoRefresh || self.flows.isEmpty {
                    await self.refreshNow()
                }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    func stopPolling() {
        refreshTask?.cancel()
        refreshTask = nil
    }

    func clearFilters() {
        searchText = ""
        selectedDirection = nil
        selectedProtocol = nil
        selectedApp = nil
        selectedDomain = nil
        selectedInterface = nil
        selectedEventKind = nil
        timeRange = .all
        Task { await refreshNow() }
    }

    func drillIntoApp(_ processName: String) {
        selectedApp = processName
        selectedDomain = nil
        mode = .flows
        Task { await refreshNow() }
    }

    func drillIntoDomain(_ domain: String) {
        selectedDomain = domain
        selectedApp = nil
        mode = .flows
        Task { await refreshNow() }
    }

    func refreshNow() async {
        let dbPath = databasePath
        let now = Date().timeIntervalSince1970
        let sinceTs = timeRange.lookbackSeconds.map { now - $0 }
        let timelineSince = sinceTs ?? (now - 1800)
        let bucketSec = timeRange.bucketSeconds

        let filter = QueryFilter(
            search: searchText,
            direction: selectedDirection,
            appProtocol: selectedProtocol,
            processName: selectedApp,
            domain: selectedDomain,
            interfaceName: selectedInterface,
            eventKind: selectedEventKind,
            sinceTimestamp: sinceTs,
            hideKernel: hideKernel,
            hideLoopback: hideLoopback,
            sortBy: sortBy,
            limit: 600
        )
        let activeFlowKey = selectedFlow?.flowKey
        let hideKernelFlag = hideKernel

        let snapshot = await Task.detached(priority: .userInitiated) {
            Self.loadSnapshot(
                dbPath: dbPath,
                filter: filter,
                sinceTs: sinceTs,
                timelineSince: timelineSince,
                bucketSec: bucketSec,
                hideKernel: hideKernelFlag,
                activeFlowKey: activeFlowKey
            )
        }.value

        applySnapshot(snapshot, now: now)
    }

    func loadEventsForSelectedFlow() {
        guard let flowKey = selectedFlow?.flowKey else {
            selectedFlowEvents = []
            return
        }
        let dbPath = databasePath
        Task {
            let loaded = await Task.detached(priority: .userInitiated) { () -> [RequestEvent] in
                guard let store = try? SQLiteStore(path: dbPath, readOnly: true) else { return [] }
                return (try? store.fetchEvents(forFlowKey: flowKey, limit: 200)) ?? []
            }.value
            self.selectedFlowEvents = loaded
        }
    }

    func cliExecutablePath() -> String {
        let bundled = Bundle.main.executableURL?
            .deletingLastPathComponent()
            .appendingPathComponent("spyglass").path
        if let bundled, FileManager.default.isExecutableFile(atPath: bundled) {
            return bundled
        }
        return "spyglass"
    }

    func recordCommand() -> String {
        let cliPath = cliExecutablePath()
        let quotedCLI = cliPath.contains(" ") ? "\"\(cliPath)\"" : cliPath
        if databasePath != SpyglassPaths.defaultDatabasePath() {
            return "sudo \(quotedCLI) record --db \"\(databasePath)\""
        }
        return "sudo \(quotedCLI) record"
    }

    func copyRecordCommand() {
        copyText(recordCommand(), label: "record command")
    }

    func copyInspectCommand(for flow: FlowRecord) {
        let cliPath = cliExecutablePath()
        let quoted = cliPath.contains(" ") ? "\"\(cliPath)\"" : cliPath
        copyText("\(quoted) inspect \(flow.id)", label: "inspect command")
    }

    func openLogsFolder() {
        SpyglassPaths.ensureAgentSymlink()
        refreshSummarySnapshot()
        let dir = URL(fileURLWithPath: databasePath).deletingLastPathComponent()
        NSWorkspace.shared.open(dir)
        statusMessage = "Opened ~/.spyglass/"
    }

    func refreshSummarySnapshot() {
        let dbPath = databasePath
        guard FileManager.default.fileExists(atPath: dbPath) else { return }
        Task.detached(priority: .utility) {
            if let store = try? SQLiteStore(path: dbPath, readOnly: true) {
                AgentLogExporter(databasePath: dbPath).writeSummary(from: store)
            }
        }
    }

    func startCaptureWithAdminPrompt() {
        let cliPath = cliExecutablePath()
        guard FileManager.default.isExecutableFile(atPath: cliPath) else {
            lastError = "Bundled spyglass CLI not found at \(cliPath)"
            return
        }
        let dbArg = databasePath.replacingOccurrences(of: "\"", with: "\\\"")
        let cliEscaped = cliPath.replacingOccurrences(of: "\"", with: "\\\"")
        let shellCmd = "\"\(cliEscaped)\" record --quiet --db \"\(dbArg)\" >/tmp/spyglass-recorder.log 2>&1 &"
        let script = "do shell script \"\(shellCmd.replacingOccurrences(of: "\"", with: "\\\""))\" with administrator privileges"
        runAppleScript(script, successNote: "Started passive capture")
    }

    func stopRunningCapture() {
        guard let stats = captureStats, stats.isAlive, stats.recorderPid > 1 else { return }
        let script = "do shell script \"kill -TERM \(stats.recorderPid)\" with administrator privileges"
        runAppleScript(script, successNote: "Stopped recorder (pid \(stats.recorderPid))")
    }

    func pruneOlderThan(hours: Int) {
        let dbPath = databasePath
        let cutoff = Date().timeIntervalSince1970 - Double(hours * 3600)
        Task {
            let errorText = await Task.detached { () -> String? in
                do {
                    let store = try SQLiteStore(path: dbPath, readOnly: false)
                    try store.pruneOlderThan(cutoffTimestamp: cutoff)
                    return nil
                } catch {
                    return error.localizedDescription
                }
            }.value
            if let errorText {
                self.lastError = errorText
            } else {
                self.statusMessage = "Pruned records older than \(hours)h"
                await self.refreshNow()
            }
        }
    }

    func copyText(_ text: String, label: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        statusMessage = "Copied \(label)"
    }

    func revealBinary(at path: String) {
        guard !path.isEmpty, FileManager.default.fileExists(atPath: path) else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    func clearDatabase() {
        let dbPath = databasePath
        Task {
            let errorText = await Task.detached { () -> String? in
                do {
                    let store = try SQLiteStore(path: dbPath, readOnly: false)
                    try store.clearAll()
                    return nil
                } catch {
                    return error.localizedDescription
                }
            }.value
            if let errorText {
                self.lastError = errorText
            } else {
                self.selectedFlowId = nil
                self.selectedEventId = nil
                self.previousSample = nil
                self.statusMessage = "Cleared recorded traffic"
                await self.refreshNow()
            }
        }
    }

    func exportVisibleJSON() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "spyglass-\(mode.rawValue.lowercased()).json"
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        do {
            let data: Data
            switch mode {
            case .flows: data = try encoder.encode(flows)
            case .events: data = try encoder.encode(events)
            case .apps: data = try encoder.encode(filteredApps)
            case .domains: data = try encoder.encode(filteredDomains)
            }
            try data.write(to: url)
            statusMessage = "Exported to \(url.lastPathComponent)"
        } catch {
            lastError = "Export failed: \(error.localizedDescription)"
        }
    }
}

private extension InspectorStore {
    struct SnapshotData: Sendable {
        let flows: [FlowRecord]
        let events: [RequestEvent]
        let topApps: [AppSummary]
        let topDomains: [DomainSummary]
        let timeline: [TrafficBucket]
        let interfaces: [String]
        let captureStats: CaptureStats?
        let totals: StoreTotals
        let dbSizeBytes: Int64
        let selectedFlowEvents: [RequestEvent]
    }

    enum SnapshotResult: Sendable {
        case success(SnapshotData)
        case missingDatabase
        case failure(String)
    }

    func applySnapshot(_ snapshot: SnapshotResult, now: Double) {
        switch snapshot {
        case .success(let data):
            updateLiveRates(now: now, totals: data.totals, stats: data.captureStats)
            self.flows = data.flows
            self.events = data.events
            self.topApps = data.topApps
            self.topDomains = data.topDomains
            self.timeline = data.timeline
            self.availableInterfaces = data.interfaces
            self.captureStats = data.captureStats
            self.totals = data.totals
            self.dbFileSizeBytes = data.dbSizeBytes
            self.selectedFlowEvents = data.selectedFlowEvents
            self.lastError = nil
        case .missingDatabase:
            self.flows = []
            self.events = []
            self.topApps = []
            self.topDomains = []
            self.timeline = []
            self.availableInterfaces = []
            self.captureStats = nil
            self.totals = StoreTotals()
            self.dbFileSizeBytes = 0
            self.selectedFlowEvents = []
            self.bytesInPerSec = 0
            self.bytesOutPerSec = 0
            self.packetsPerSec = 0
            self.lastError = nil
        case .failure(let message):
            self.lastError = message
        }
    }

    func updateLiveRates(now: Double, totals: StoreTotals, stats: CaptureStats?) {
        let currentPkts = stats?.packetsReceived ?? 0
        if let prev = previousSample {
            let elapsed = max(0.25, now - prev.time)
            if stats?.isAlive == true {
                bytesInPerSec = Double(max(0, totals.bytesIn - prev.bytesIn)) / elapsed
                bytesOutPerSec = Double(max(0, totals.bytesOut - prev.bytesOut)) / elapsed
                packetsPerSec = Double(max(0, currentPkts - prev.packets)) / elapsed
            } else {
                bytesInPerSec = 0
                bytesOutPerSec = 0
                packetsPerSec = 0
            }
        }
        previousSample = RateSample(time: now, bytesIn: totals.bytesIn, bytesOut: totals.bytesOut, packets: currentPkts)
    }

    func runAppleScript(_ source: String, successNote: String) {
        Task {
            let result = await Task.detached { () -> String? in
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
                proc.arguments = ["-e", source]
                let errPipe = Pipe()
                proc.standardError = errPipe
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    if proc.terminationStatus == 0 { return nil }
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    return String(bytes: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
                        ?? "Authorization cancelled"
                } catch {
                    return error.localizedDescription
                }
            }.value
            if let errorText = result, !errorText.isEmpty {
                self.lastError = errorText
            } else {
                self.statusMessage = successNote
                try? await Task.sleep(for: .milliseconds(600))
                await self.refreshNow()
            }
        }
    }

    nonisolated static func loadSnapshot(
        dbPath: String,
        filter: QueryFilter,
        sinceTs: Double?,
        timelineSince: Double,
        bucketSec: Int,
        hideKernel: Bool,
        activeFlowKey: String?
    ) -> SnapshotResult {
        guard FileManager.default.fileExists(atPath: dbPath) else {
            return .missingDatabase
        }
        do {
            let store = try SQLiteStore(path: dbPath, readOnly: true)
            let flows = try store.fetchFlows(filter: filter)
            let events = try store.fetchEvents(filter: filter)
            let topApps = try store.fetchTopApps(limit: 150, sinceTimestamp: sinceTs, hideKernel: hideKernel)
            let topDomains = try store.fetchTopDomains(limit: 150, sinceTimestamp: sinceTs, hideKernel: hideKernel)
            let timeline = try store.fetchTimelineBuckets(
                sinceTimestamp: timelineSince,
                bucketSeconds: bucketSec,
                hideKernel: hideKernel
            )
            let interfaces = try store.fetchInterfaces()
            let stats = try store.fetchStats()
            let totals = try store.fetchTotals(sinceTimestamp: sinceTs, hideKernel: hideKernel)
            let dbSize = store.databaseFileSizeBytes()
            let flowEvents: [RequestEvent] = if let key = activeFlowKey {
                try store.fetchEvents(forFlowKey: key, limit: 200)
            } else {
                []
            }
            return .success(SnapshotData(
                flows: flows,
                events: events,
                topApps: topApps,
                topDomains: topDomains,
                timeline: timeline,
                interfaces: interfaces,
                captureStats: stats,
                totals: totals,
                dbSizeBytes: dbSize,
                selectedFlowEvents: flowEvents
            ))
        } catch {
            return .failure(error.localizedDescription)
        }
    }

    static func resolveInitialDatabasePath() -> String {
        let args = CommandLine.arguments
        if let idx = args.firstIndex(of: "--db"), idx + 1 < args.count {
            return (args[idx + 1] as NSString).expandingTildeInPath
        }
        return SpyglassPaths.defaultDatabasePath()
    }
}
