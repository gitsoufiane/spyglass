import Foundation
@testable import SpyglassCore
import XCTest

final class FlowAndStoreTests: XCTestCase {
    func testFlowCorrelationDNSAndHTTP() {
        let tracker = FlowTracker(sessionId: "test-session")
        _ = tracker.ingest(makeDNSPacket(domain: "example.org", ipv4: [93, 184, 216, 34]))
        XCTAssertEqual(tracker.cachedDomain(for: "93.184.216.34", now: 1_005.0), "example.org")

        let req = Data("GET /status HTTP/1.1\r\nHost: example.org\r\n\r\n".utf8)
        let res = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".utf8)
        _ = tracker.ingest(makeTCPPacket(direction: .outbound, timestamp: 1_001.0, length: 200, payload: req))
        _ = tracker.ingest(makeTCPPacket(direction: .inbound, timestamp: 1_001.2, length: 350, payload: res))

        let batch = tracker.drainPendingBatch(now: 1_003.0)
        XCTAssertEqual(batch.flows.count, 2)
        let httpFlow = batch.flows.first { $0.appProtocol == "HTTP" }
        XCTAssertEqual(httpFlow?.direction, "both")
        XCTAssertEqual(httpFlow?.initialDirection, "out")
        XCTAssertEqual(httpFlow?.domain, "example.org")
        XCTAssertEqual(httpFlow?.bytesOut, 200)
        XCTAssertEqual(httpFlow?.bytesIn, 350)
        XCTAssertEqual(httpFlow?.httpMethod, "GET")
        XCTAssertEqual(httpFlow?.httpPath, "/status")
        XCTAssertEqual(httpFlow?.httpStatus, 200)
    }

    func testConcurrentWALPersistenceAndQueries() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("spyglass-tests-\(UUID().uuidString)")
        let dbPath = tempDir.appendingPathComponent("capture.sqlite").path
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let writer = try SQLiteStore(path: dbPath, readOnly: false)
        let reader = try SQLiteStore(path: dbPath, readOnly: true)
        let tracker = FlowTracker(sessionId: "wal-session")

        _ = tracker.ingest(makeDNSPacket(domain: "example.org", ipv4: [93, 184, 216, 34]))
        let req = Data("GET /status HTTP/1.1\r\nHost: example.org\r\n\r\n".utf8)
        let res = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".utf8)
        _ = tracker.ingest(makeTCPPacket(direction: .outbound, timestamp: 1_001.0, length: 200, payload: req))
        _ = tracker.ingest(makeTCPPacket(direction: .inbound, timestamp: 1_001.2, length: 350, payload: res))
        _ = tracker.ingest(makeIncomingSSHPacket())

        let batch = tracker.drainPendingBatch(now: 1_003.0)
        let stats = CaptureStats(
            sessionId: "wal-session",
            startedAt: 1_000.0,
            updatedAt: 1_003.0,
            recorderPid: 99,
            packetsReceived: 4,
            packetsDroppedKernel: 0,
            packetsDroppedInterface: 0,
            bytesCaptured: batch.totalBytesCaptured,
            activeFlows: Int64(batch.activeFlowCount),
            interfaceSpec: "pktap,all",
            isRunning: true
        )
        try writer.persist(flows: batch.flows, events: batch.events, stats: stats)

        XCTAssertEqual(try reader.fetchFlows().count, 3)

        let curlFlow = try XCTUnwrap(
            reader.fetchFlows(filter: QueryFilter(appProtocol: "HTTP", processName: "curl")).first
        )
        XCTAssertEqual(try reader.fetchEvents(forFlowKey: curlFlow.flowKey).map(\.kind), ["http_request", "http_response"])

        let incoming = try reader.fetchFlows(filter: QueryFilter(direction: "in", processName: "sshd"))
        XCTAssertEqual(incoming.count, 1)
        XCTAssertEqual(incoming.first?.localPort, 22)

        XCTAssertGreaterThanOrEqual(try reader.fetchFlows(filter: QueryFilter(search: "example.org")).count, 2)
        XCTAssertEqual(try reader.fetchTopApps(limit: 10).first?.processName, "curl")
        XCTAssertEqual(try reader.fetchTopDomains(limit: 10).first?.domain, "example.org")
        XCTAssertEqual(try reader.fetchStats()?.packetsDroppedKernel, 0)

        let totals = try reader.fetchTotals()
        XCTAssertEqual(totals.flows, 3)
        XCTAssertEqual(totals.events, 4)

        let byId = try reader.fetchFlow(byIdOrKey: "\(curlFlow.id)")
        XCTAssertEqual(byId?.flowKey, curlFlow.flowKey)

        try writer.clearAll()
        XCTAssertEqual(try reader.fetchTotals().flows, 0)
    }

    func testEvictedFlowResumingAccumulatesBytesAndDirection() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("spyglass-evict-\(UUID().uuidString)")
        let dbPath = tempDir.appendingPathComponent("capture.sqlite").path
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = try SQLiteStore(path: dbPath, readOnly: false)
        let tracker = FlowTracker(sessionId: "evict-session")

        _ = tracker.ingest(makeTCPPacket(direction: .outbound, timestamp: 100.0, length: 500, payload: Data()))
        let firstBatch = tracker.drainPendingBatch(now: 200.0, forceEvictAll: true)
        try store.persist(flows: firstBatch.flows, events: firstBatch.events, stats: nil)

        // Same flow resumes after eviction with inbound traffic.
        _ = tracker.ingest(makeTCPPacket(direction: .inbound, timestamp: 250.0, length: 800, payload: Data()))
        let secondBatch = tracker.drainPendingBatch(now: 251.0)
        try store.persist(flows: secondBatch.flows, events: secondBatch.events, stats: nil)

        let saved = try XCTUnwrap(store.fetchFlows().first)
        XCTAssertEqual(saved.bytesOut, 500)
        XCTAssertEqual(saved.bytesIn, 800)
        XCTAssertEqual(saved.packetsOut, 1)
        XCTAssertEqual(saved.packetsIn, 1)
        XCTAssertEqual(saved.direction, "both")
        XCTAssertEqual(saved.initialDirection, "out")
    }

    private func makeDNSPacket(domain: String, ipv4: [UInt8]) -> ParsedPacket {
        var dns = Data([0x00, 0x07, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
        for part in domain.split(separator: ".") {
            let bytes = Array(part.utf8)
            dns.append(UInt8(bytes.count))
            dns.append(contentsOf: bytes)
        }
        dns.append(0)
        dns.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
        dns.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04])
        dns.append(contentsOf: ipv4)

        return ParsedPacket(
            timestamp: 1_000.0,
            wireLength: 90,
            capturedLength: 90,
            interfaceName: "en0",
            direction: .inbound,
            pid: 200,
            processName: "mDNSResponder",
            effectivePid: 300,
            effectiveProcessName: "Safari",
            pktapFlowId: 1,
            isRetransmit: false,
            ipVersion: 4,
            srcIP: "1.1.1.1",
            dstIP: "192.168.1.5",
            transport: .udp,
            srcPort: 53,
            dstPort: 55111,
            tcpFlags: [],
            icmpType: 0,
            icmpCode: 0,
            payload: dns
        )
    }

    private func makeTCPPacket(
        direction: PacketDirection,
        timestamp: Double,
        length: Int,
        payload: Data
    ) -> ParsedPacket {
        let isOut = direction == .outbound
        return ParsedPacket(
            timestamp: timestamp,
            wireLength: length,
            capturedLength: length,
            interfaceName: "en0",
            direction: direction,
            pid: 555,
            processName: "curl",
            effectivePid: -1,
            effectiveProcessName: "",
            pktapFlowId: 2,
            isRetransmit: false,
            ipVersion: 4,
            srcIP: isOut ? "192.168.1.5" : "93.184.216.34",
            dstIP: isOut ? "93.184.216.34" : "192.168.1.5",
            transport: .tcp,
            srcPort: isOut ? 51000 : 80,
            dstPort: isOut ? 80 : 51000,
            tcpFlags: [.psh, .ack],
            icmpType: 0,
            icmpCode: 0,
            payload: payload
        )
    }

    private func makeIncomingSSHPacket() -> ParsedPacket {
        ParsedPacket(
            timestamp: 1_002.0,
            wireLength: 120,
            capturedLength: 120,
            interfaceName: "en0",
            direction: .inbound,
            pid: 888,
            processName: "sshd",
            effectivePid: -1,
            effectiveProcessName: "",
            pktapFlowId: 3,
            isRetransmit: false,
            ipVersion: 4,
            srcIP: "192.168.1.99",
            dstIP: "192.168.1.5",
            transport: .tcp,
            srcPort: 49999,
            dstPort: 22,
            tcpFlags: [.syn],
            icmpType: 0,
            icmpCode: 0,
            payload: Data()
        )
    }
}
