import Foundation
import SQLite3

public enum AuditSeverity: String, Sendable, Codable {
    case high
    case warn
    case info
}

public struct AuditFinding: Sendable, Codable, Equatable {
    public let severity: AuditSeverity
    public let category: String
    public let title: String
    public let detail: String
    public let evidence: [String: String]
}

public struct AuditFindingCounts: Sendable, Codable, Equatable {
    public let high: Int
    public let warn: Int
    public let info: Int
}

public struct AuditReport: Sendable, Codable {
    public let generatedAt: String
    public let windowMinutes: Double?
    public let databasePath: String
    public let symlinkDirectory: String
    public let captureStats: CaptureStats?
    public let totals: StoreTotals
    public let directions: DirectionSummary
    public let interfaces: [String]
    public let counts: AuditFindingCounts
    public let findings: [AuditFinding]
}

/// Runs deterministic security, privacy, and anomaly checks over recorded Spyglass traffic.
public enum NetworkAuditor {
    private static let trackerPatterns: [String] = [
        "datadoghq.com", "posthog.com", "sentry.io", "segment.io", "segment.com",
        "mixpanel.com", "amplitude.com", "doubleclick.net", "google-analytics.com",
        "gvt2.com", "analytics.brew.sh", "statsig", "crashlytics"
    ]

    private static let systemPrefixes: [String] = [
        "/System/", "/usr/", "/Applications/", "/Library/",
        "/opt/homebrew/", "/private/var/run/com.apple."
    ]

    public static func audit(
        store: SQLiteStore,
        sinceMinutes: Double? = nil,
        verifyCodeSignatures: Bool = true
    ) throws -> AuditReport {
        let sinceTs = sinceMinutes.map { Date().timeIntervalSince1970 - ($0 * 60.0) }
        let totals = try store.fetchTotals(sinceTimestamp: sinceTs, hideKernel: false)
        let stats = try store.fetchStats()
        let directions = try store.fetchDirectionSummary(sinceTimestamp: sinceTs)
        let interfaces = try store.fetchInterfaces()
        let apps = try store.fetchTopApps(limit: 200, sinceTimestamp: sinceTs, hideKernel: true)
        let domains = try store.fetchTopDomains(limit: 200, sinceTimestamp: sinceTs, hideKernel: false)
        let incoming = try store.fetchIncomingExternalFlows(limit: 25, sinceTimestamp: sinceTs)
        let httpEvents = try store.fetchEvents(filter: QueryFilter(
            eventKind: "http_request",
            sinceTimestamp: sinceTs,
            hideLoopback: true,
            limit: 50
        ))

        var findings: [AuditFinding] = []
        let sigInspector = CodeSignatureInspector()
        appendBinaryFindings(apps: apps, verifySignatures: verifyCodeSignatures, inspector: sigInspector, into: &findings)
        appendChurnAndUploadFindings(apps: apps, into: &findings)
        appendTrackerFindings(domains: domains, into: &findings)
        appendPlaintextHTTPFindings(events: httpEvents, into: &findings)
        appendIncomingFindings(incoming: incoming, into: &findings)

        let counts = AuditFindingCounts(
            high: findings.filter { $0.severity == .high }.count,
            warn: findings.filter { $0.severity == .warn }.count,
            info: findings.filter { $0.severity == .info }.count
        )

        return AuditReport(
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            windowMinutes: sinceMinutes,
            databasePath: store.path,
            symlinkDirectory: SpyglassPaths.agentSymlinkPath(),
            captureStats: stats,
            totals: totals,
            directions: directions,
            interfaces: interfaces,
            counts: counts,
            findings: findings
        )
    }
}

private extension NetworkAuditor {
    static func appendBinaryFindings(
        apps: [AppSummary],
        verifySignatures: Bool,
        inspector: CodeSignatureInspector,
        into findings: inout [AuditFinding]
    ) {
        for app in apps where !app.processPath.isEmpty {
            let isNonSystem = !systemPrefixes.contains { app.processPath.hasPrefix($0) }
            guard isNonSystem else { continue }

            let sig = verifySignatures ? inspector.inspect(path: app.processPath) : nil
            let sigLabel: String
            let severity: AuditSeverity
            if let sig {
                if !sig.signed || !sig.valid {
                    sigLabel = "unsigned/invalid"
                    severity = app.bytesOut > 1024 ? .high : .warn
                } else if sig.isAdHoc {
                    sigLabel = "ad-hoc (\(sig.signingIdentifier))"
                    severity = .warn
                } else {
                    let team = sig.teamIdentifier.isEmpty ? "apple" : sig.teamIdentifier
                    sigLabel = "signed (\(sig.signingIdentifier), team=\(team))"
                    severity = .info
                }
            } else {
                sigLabel = "not-checked"
                severity = .info
            }

            findings.append(AuditFinding(
                severity: severity,
                category: "non_system_binary",
                title: "Non-system binary: \(app.processName)",
                detail: "\(app.processPath) [\(sigLabel)] — \(app.flowCount) flows, ↑ \(ByteFormatting.format(app.bytesOut)), ↓ \(ByteFormatting.format(app.bytesIn))",
                evidence: [
                    "process": app.processName,
                    "path": app.processPath,
                    "signature": sigLabel,
                    "flows": "\(app.flowCount)",
                    "bytes_out": "\(app.bytesOut)",
                    "bytes_in": "\(app.bytesIn)"
                ]
            ))
        }
    }

    static func appendChurnAndUploadFindings(apps: [AppSummary], into findings: inout [AuditFinding]) {
        for app in apps where app.distinctPids >= 5 {
            let severity: AuditSeverity = app.distinctPids >= 25 ? .warn : .info
            findings.append(AuditFinding(
                severity: severity,
                category: "pid_churn",
                title: "High process churn: \(app.processName) (\(app.distinctPids) PIDs)",
                detail: "\(app.distinctPids) distinct PIDs across \(app.flowCount) flows, ↑ \(ByteFormatting.format(app.bytesOut))",
                evidence: [
                    "process": app.processName,
                    "distinct_pids": "\(app.distinctPids)",
                    "flows": "\(app.flowCount)",
                    "bytes_out": "\(app.bytesOut)"
                ]
            ))
        }

        for app in apps where app.bytesOut >= 5 * 1024 * 1024 && app.bytesOut > app.bytesIn {
            findings.append(AuditFinding(
                severity: .warn,
                category: "high_upload",
                title: "Upload-heavy app: \(app.processName)",
                detail: "Uploaded \(ByteFormatting.format(app.bytesOut)) vs downloaded \(ByteFormatting.format(app.bytesIn)) across \(app.flowCount) flows",
                evidence: [
                    "process": app.processName,
                    "bytes_out": "\(app.bytesOut)",
                    "bytes_in": "\(app.bytesIn)",
                    "flows": "\(app.flowCount)"
                ]
            ))
        }
    }

    static func appendTrackerFindings(domains: [DomainSummary], into findings: inout [AuditFinding]) {
        for item in domains {
            let lower = item.domain.lowercased()
            guard trackerPatterns.contains(where: { lower.contains($0) }) else { continue }
            findings.append(AuditFinding(
                severity: item.bytesOut > 1024 * 1024 ? .warn : .info,
                category: "telemetry_tracker",
                title: "Telemetry/analytics domain: \(item.domain)",
                detail: "Contacted by \(item.topApp.isEmpty ? "unknown" : item.topApp) (\(item.appCount) apps, \(item.flowCount) flows, ↑ \(ByteFormatting.format(item.bytesOut)))",
                evidence: [
                    "domain": item.domain,
                    "top_app": item.topApp,
                    "flows": "\(item.flowCount)",
                    "bytes_out": "\(item.bytesOut)"
                ]
            ))
        }
    }

    static func appendPlaintextHTTPFindings(events: [RequestEvent], into findings: inout [AuditFinding]) {
        for event in events.prefix(15) {
            findings.append(AuditFinding(
                severity: .warn,
                category: "external_plaintext_http",
                title: "Unencrypted external HTTP: \(event.displayApp)",
                detail: "\(event.summary) -> \(event.domain.isEmpty ? event.remoteEndpoint : event.domain)",
                evidence: [
                    "process": event.processName,
                    "domain": event.domain,
                    "remote": event.remoteEndpoint,
                    "summary": event.summary
                ]
            ))
        }
    }

    static func appendIncomingFindings(incoming: [IncomingFlowSummary], into findings: inout [AuditFinding]) {
        for flow in incoming.prefix(15) where flow.appProtocol != "mDNS" {
            findings.append(AuditFinding(
                severity: .info,
                category: "incoming_external",
                title: "External incoming to \(flow.processName):\(flow.localPort)",
                detail: "\(flow.appProtocol) from \(flow.remoteIP):\(flow.remotePort) on \(flow.interfaceName) (↓ \(ByteFormatting.format(flow.bytesIn)) ↑ \(ByteFormatting.format(flow.bytesOut)))",
                evidence: [
                    "process": flow.processName,
                    "interface": flow.interfaceName,
                    "local_port": "\(flow.localPort)",
                    "remote": "\(flow.remoteIP):\(flow.remotePort)",
                    "domain": flow.domain
                ]
            ))
        }
    }
}
