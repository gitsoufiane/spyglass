import Foundation
@testable import SpyglassCore
import XCTest

final class AgentToolsTests: XCTestCase {
    func testCodeSignatureInspectorValidatesAppleBinaryAndMissingPath() {
        let inspector = CodeSignatureInspector()
        let appleSig = inspector.inspect(path: "/bin/ls")
        XCTAssertTrue(appleSig.signed)
        XCTAssertTrue(appleSig.valid)
        XCTAssertTrue(appleSig.isApple)

        let missingSig = inspector.inspect(path: "/nonexistent/spyglass-missing-bin")
        XCTAssertFalse(missingSig.signed)
        XCTAssertFalse(missingSig.valid)
    }

    func testReadOnlySQLAllowsSelectAndBlocksWritesAndMultiStatements() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("spyglass-sql-\(UUID().uuidString)")
        let dbPath = tempDir.appendingPathComponent("spyglass.sqlite").path
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let writer = try SQLiteStore(path: dbPath, readOnly: false)
        try writer.persist(flows: [makeSampleFlow(key: "f1", pid: 101, app: "curl", path: "/usr/bin/curl", domain: "example.com", bytesOut: 100)], events: [], stats: nil)

        let reader = try SQLiteStore(path: dbPath, readOnly: true)
        let schemas = try reader.fetchSchema()
        XCTAssertEqual(schemas.map(\.table), ["flows", "events", "capture_stats"])

        let res = try reader.executeReadOnlySQL("SELECT process_name, bytes_out FROM flows WHERE pid > 0;")
        XCTAssertEqual(res.rowCount, 1)
        XCTAssertEqual(res.rows.first?["process_name"], .text("curl"))
        XCTAssertEqual(res.rows.first?["bytes_out"], .integer(100))

        XCTAssertThrowsError(try reader.executeReadOnlySQL("DELETE FROM flows"))
        XCTAssertThrowsError(try reader.executeReadOnlySQL("DROP TABLE flows"))
        XCTAssertThrowsError(try reader.executeReadOnlySQL("SELECT 1; DELETE FROM flows"))
    }

    func testNetworkAuditorDetectsChurnTrackersPlaintextHTTPIncomingAndUploads() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("spyglass-audit-\(UUID().uuidString)")
        let dbPath = tempDir.appendingPathComponent("spyglass.sqlite").path
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = try SQLiteStore(path: dbPath, readOnly: false)
        var flows: [FlowRecord] = []
        for pidOffset in 0..<6 {
            flows.append(makeSampleFlow(
                key: "churn-\(pidOffset)",
                pid: Int32(2000 + pidOffset),
                app: "noisy-cli",
                path: "/Users/test/bin/noisy-cli",
                domain: "http-intake.logs.us5.datadoghq.com",
                bytesOut: 1_200_000,
                bytesIn: 20_000
            ))
        }
        flows.append(makeSampleFlow(
            key: "incoming-ext",
            pid: 3001,
            app: "custom-srv",
            path: "/usr/bin/true",
            domain: "remote.example.net",
            direction: "in",
            bytesOut: 100,
            bytesIn: 5000
        ))

        let httpEvent = RequestEvent(
            id: 0, flowKey: "churn-0", timestamp: 1_000, direction: "out", interfaceName: "en0",
            pid: 2000, processName: "noisy-cli", effectiveProcess: "", kind: "http_request",
            appProtocol: "HTTP", localEndpoint: "192.168.1.5:50000", remoteEndpoint: "93.184.216.34:80",
            domain: "plain.example.com", summary: "GET /leak", detailsJSON: "{}", byteLength: 180
        )
        try store.persist(flows: flows, events: [httpEvent], stats: nil)

        let report = try NetworkAuditor.audit(store: store, verifyCodeSignatures: true)
        let categories = Set(report.findings.map(\.category))
        XCTAssertTrue(categories.contains("non_system_binary"))
        XCTAssertTrue(categories.contains("pid_churn"))
        XCTAssertTrue(categories.contains("telemetry_tracker"))
        XCTAssertTrue(categories.contains("high_upload"))
        XCTAssertTrue(categories.contains("external_plaintext_http"))
        XCTAssertTrue(categories.contains("incoming_external"))
        XCTAssertGreaterThanOrEqual(report.counts.high, 1)
    }

    private func makeSampleFlow(
        key: String,
        pid: Int32,
        app: String,
        path: String,
        domain: String,
        direction: String = "out",
        bytesOut: Int64 = 500,
        bytesIn: Int64 = 200
    ) -> FlowRecord {
        FlowRecord(
            id: 0, flowKey: key, sessionId: "s1", firstSeen: 1_000, lastSeen: 1_005,
            direction: direction, initialDirection: direction, interfaceName: "en0",
            transportProtocol: "TCP", appProtocol: "HTTPS/TLS", pid: pid, processName: app,
            processPath: path, effectivePid: -1, effectiveProcess: "", parentPid: 1,
            parentProcess: "launchd", localIP: "192.168.1.5", localPort: 50000,
            remoteIP: "93.184.216.34", remotePort: 443, domain: domain,
            bytesIn: bytesIn, bytesOut: bytesOut, packetsIn: 2, packetsOut: 4,
            tlsVersion: "TLS 1.3", tlsALPN: "h2", httpMethod: "", httpPath: "",
            httpStatus: 0, summary: "TLS 1.3 \(domain)"
        )
    }
}
