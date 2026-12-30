import CommonCrypto
import CryptoKit
import Foundation
@testable import SpyglassCore
import SQLite3
import XCTest

final class UpgradesTests: XCTestCase {
    func testProcessResolverResolvesCurrentProcessAndParent() {
        let resolver = ProcessResolver()
        let details = resolver.resolve(pid: getpid(), processName: "xctest", now: 1_000.0)
        XCTAssertFalse(details.path.isEmpty)
        XCTAssertGreaterThan(details.parentPid, 0)
        XCTAssertFalse(details.parentName.isEmpty)
    }

    func testKernelTrailingPacketsMergeIntoOwningAppFlow() {
        let tracker = FlowTracker(sessionId: "dedup-session")
        let appPacket = ParsedPacket(
            timestamp: 100.0,
            wireLength: 1_200,
            capturedLength: 1_200,
            interfaceName: "en0",
            direction: .outbound,
            pid: 4242,
            processName: "claude",
            effectivePid: 4242,
            effectiveProcessName: "claude",
            pktapFlowId: 1,
            isRetransmit: false,
            ipVersion: 4,
            srcIP: "192.168.1.5",
            dstIP: "160.79.104.10",
            transport: .tcp,
            srcPort: 54000,
            dstPort: 443,
            tcpFlags: [.psh, .ack],
            icmpType: 0,
            icmpCode: 0,
            payload: Data()
        )
        let kernelFin = ParsedPacket(
            timestamp: 100.2,
            wireLength: 86,
            capturedLength: 86,
            interfaceName: "en0",
            direction: .inbound,
            pid: 0,
            processName: "kernel_task",
            effectivePid: 4242,
            effectiveProcessName: "claude",
            pktapFlowId: 1,
            isRetransmit: false,
            ipVersion: 4,
            srcIP: "160.79.104.10",
            dstIP: "192.168.1.5",
            transport: .tcp,
            srcPort: 443,
            dstPort: 54000,
            tcpFlags: [.fin, .ack],
            icmpType: 0,
            icmpCode: 0,
            payload: Data()
        )
        let kernelAck = ParsedPacket(
            timestamp: 100.3,
            wireLength: 172,
            capturedLength: 172,
            interfaceName: "en0",
            direction: .outbound,
            pid: -1,
            processName: "",
            effectivePid: -1,
            effectiveProcessName: "",
            pktapFlowId: 1,
            isRetransmit: false,
            ipVersion: 4,
            srcIP: "192.168.1.5",
            dstIP: "160.79.104.10",
            transport: .tcp,
            srcPort: 54000,
            dstPort: 443,
            tcpFlags: [.ack],
            icmpType: 0,
            icmpCode: 0,
            payload: Data()
        )

        _ = tracker.ingest(appPacket)
        _ = tracker.ingest(kernelFin)
        _ = tracker.ingest(kernelAck)

        let batch = tracker.drainPendingBatch(now: 101.0)
        XCTAssertEqual(batch.flows.count, 1)
        XCTAssertEqual(batch.flows.first?.processName, "claude")
        XCTAssertEqual(batch.flows.first?.bytesOut, 1_372)
        XCTAssertEqual(batch.flows.first?.bytesIn, 86)
        XCTAssertEqual(batch.flows.first?.direction, "both")
    }

    func testQUICv1InitialDecryptsSNIAndALPN() throws {
        let packet = try buildEncryptedQUICv1Initial(sni: "quic.example.com", alpn: ["h3"])
        let parsed = ProtocolInspectors.parseQUIC(packet)
        XCTAssertEqual(parsed?.version, "QUICv1")
        XCTAssertEqual(parsed?.packetType, "Initial")
        XCTAssertEqual(parsed?.sni, "quic.example.com")
        XCTAssertEqual(parsed?.alpn, ["h3"])
    }

    func testLegacyDatabaseReadOnlyAndMigrationAndAnalytics() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("spyglass-legacy-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let dbPath = tempDir.appendingPathComponent("legacy.sqlite").path
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Create a v1 schema DB without parent_pid / parent_process columns.
        var handle: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbPath, &handle), SQLITE_OK)
        let createSQL = """
            CREATE TABLE flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT, flow_key TEXT UNIQUE NOT NULL, session_id TEXT NOT NULL,
                first_seen REAL NOT NULL, last_seen REAL NOT NULL, direction TEXT NOT NULL, initial_direction TEXT NOT NULL,
                interface_name TEXT NOT NULL, protocol TEXT NOT NULL, app_protocol TEXT NOT NULL,
                pid INTEGER NOT NULL, process_name TEXT NOT NULL, process_path TEXT NOT NULL,
                effective_pid INTEGER NOT NULL, effective_process TEXT NOT NULL,
                local_ip TEXT NOT NULL, local_port INTEGER NOT NULL, remote_ip TEXT NOT NULL, remote_port INTEGER NOT NULL,
                domain TEXT NOT NULL DEFAULT '', bytes_in INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0,
                packets_in INTEGER NOT NULL DEFAULT 0, packets_out INTEGER NOT NULL DEFAULT 0,
                tls_version TEXT NOT NULL DEFAULT '', tls_alpn TEXT NOT NULL DEFAULT '',
                http_method TEXT NOT NULL DEFAULT '', http_path TEXT NOT NULL DEFAULT '',
                http_status INTEGER NOT NULL DEFAULT 0, summary TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, flow_key TEXT NOT NULL, timestamp REAL NOT NULL,
                direction TEXT NOT NULL, interface_name TEXT NOT NULL, pid INTEGER NOT NULL,
                process_name TEXT NOT NULL, effective_process TEXT NOT NULL, kind TEXT NOT NULL,
                app_protocol TEXT NOT NULL, local_endpoint TEXT NOT NULL, remote_endpoint TEXT NOT NULL,
                domain TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '',
                details_json TEXT NOT NULL DEFAULT '{}', byte_length INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO flows (flow_key, session_id, first_seen, last_seen, direction, initial_direction,
                interface_name, protocol, app_protocol, pid, process_name, process_path, effective_pid,
                effective_process, local_ip, local_port, remote_ip, remote_port, domain, bytes_in, bytes_out,
                packets_in, packets_out, summary)
            VALUES ('k1','s1',100,200,'out','out','en0','TCP','HTTPS/TLS',500,'Safari','/Applications/Safari.app/Contents/MacOS/Safari',
                    -1,'','192.168.1.5',50000,'1.1.1.1',443,'apple.com',1000,400,2,2,'TLS 1.3 apple.com'),
                   ('k2','s1',150,210,'out','out','en0','TCP','HTTPS/TLS',-1,'kernel','',
                    -1,'','192.168.1.5',50001,'1.1.1.1',443,'apple.com',0,86,0,1,'kernel');
            """
        XCTAssertEqual(sqlite3_exec(handle, createSQL, nil, nil, nil), SQLITE_OK)
        sqlite3_close(handle)

        // Read-only open on legacy schema must work without ALTER TABLE.
        let roStore = try SQLiteStore(path: dbPath, readOnly: true)
        XCTAssertEqual(try roStore.fetchFlows(filter: QueryFilter(hideKernel: true)).count, 1)
        XCTAssertEqual(try roStore.fetchFlows(filter: QueryFilter(hideKernel: false)).count, 2)
        XCTAssertEqual(try roStore.fetchInterfaces(), ["en0"])
        XCTAssertEqual(try roStore.fetchTimelineBuckets(sinceTimestamp: 0, bucketSeconds: 60).count, 1)

        // Read-write open auto-migrates parent columns and supports pruning.
        let rwStore = try SQLiteStore(path: dbPath, readOnly: false)
        XCTAssertTrue(rwStore.hasParentColumns)
        try rwStore.pruneOlderThan(cutoffTimestamp: 205.0)
        XCTAssertEqual(try rwStore.fetchFlows().count, 1)
    }

    func testAgentLogExporterWritesJSONLRotatesAndBuildsSecurityReport() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("spyglass-agent-logs-\(UUID().uuidString)")
        let dbPath = tempDir.appendingPathComponent("spyglass.sqlite").path
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = try SQLiteStore(path: dbPath, readOnly: false)
        let incomingFlow = FlowRecord(
            id: 0, flowKey: "in-1", sessionId: "s1", firstSeen: 100, lastSeen: 102,
            direction: "both", initialDirection: "in", interfaceName: "en0",
            transportProtocol: "UDP", appProtocol: "UDP", pid: 700, processName: "customd",
            processPath: "/Users/test/bin/customd", effectivePid: -1, effectiveProcess: "",
            parentPid: 1, parentProcess: "launchd", localIP: "192.168.1.5", localPort: 9000,
            remoteIP: "203.0.113.10", remotePort: 45000, domain: "peer.example.net",
            bytesIn: 2048, bytesOut: 512, packetsIn: 4, packetsOut: 2,
            tlsVersion: "", tlsALPN: "", httpMethod: "", httpPath: "", httpStatus: 0,
            summary: "UDP peer.example.net"
        )
        let sampleEvent = RequestEvent(
            id: 0, flowKey: "in-1", timestamp: 100, direction: "in", interfaceName: "en0",
            pid: 700, processName: "customd", effectiveProcess: "", kind: "flow_start",
            appProtocol: "UDP", localEndpoint: "192.168.1.5:9000", remoteEndpoint: "203.0.113.10:45000",
            domain: "peer.example.net", summary: "UDP peer.example.net", detailsJSON: "{}", byteLength: 512
        )
        try store.persist(flows: [incomingFlow], events: [sampleEvent], stats: nil)

        let exporter = AgentLogExporter(databasePath: dbPath, maxBytesBeforeRotate: 200)
        exporter.appendEvents([sampleEvent])
        exporter.appendEvents([sampleEvent])
        exporter.writeSummary(from: store)

        let jsonlText = try String(contentsOfFile: exporter.eventsLogPath, encoding: .utf8)
        XCTAssertTrue(jsonlText.contains("\"customd\""))
        let rotatedPath = exporter.eventsLogPath.replacingOccurrences(of: ".jsonl", with: ".1.jsonl")
        XCTAssertTrue(FileManager.default.fileExists(atPath: rotatedPath))

        let summaryData = try Data(contentsOf: URL(fileURLWithPath: exporter.summaryPath))
        let report = try JSONDecoder().decode(NetworkSecurityReport.self, from: summaryData)
        XCTAssertEqual(report.directions.inboundInitiatedFlows, 1)
        XCTAssertEqual(report.incomingExternalFlows.count, 1)
        XCTAssertEqual(report.nonSystemApps.first?.processName, "customd")
    }

    private func buildEncryptedQUICv1Initial(sni: String, alpn: [String]) throws -> Data {
        let dcid = Data([0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08])
        let v1Salt = Data([
            0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17,
            0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A
        ])

        let clientHello = makeTLSHandshake(sni: sni, alpn: alpn)
        var plaintext = Data([0x06, 0x00]) // CRYPTO frame, offset 0
        plaintext.append(contentsOf: [UInt8(0x40 | ((clientHello.count >> 8) & 0x3F)), UInt8(clientHello.count & 0xFF)])
        plaintext.append(clientHello)
        plaintext.append(Data(repeating: 0x00, count: 32)) // padding

        let initSecret = Data(HMAC<SHA256>.authenticationCode(for: dcid, using: SymmetricKey(data: v1Salt)))
        let clientSecret = hkdfExpand(secret: initSecret, label: "client in", length: 32)
        let keyData = hkdfExpand(secret: clientSecret, label: "quic key", length: 16)
        let ivData = hkdfExpand(secret: clientSecret, label: "quic iv", length: 12)
        let hpData = hkdfExpand(secret: clientSecret, label: "quic hp", length: 16)

        // Header: long header Initial (0xC0, 2-byte packet number -> 0xC1), version 1, dcid, empty scid, 0 token
        let payloadLen = 2 + plaintext.count + 16
        var header = Data([0xC1, 0x00, 0x00, 0x00, 0x01, UInt8(dcid.count)])
        header.append(dcid)
        header.append(0x00) // scid len 0
        header.append(0x00) // token len 0
        header.append(contentsOf: [UInt8(0x40 | ((payloadLen >> 8) & 0x3F)), UInt8(payloadLen & 0xFF)])
        let pnOffset = header.count
        header.append(contentsOf: [0x00, 0x02]) // packet number = 2

        var nonceBytes = Array(ivData)
        nonceBytes[nonceBytes.count - 1] ^= 0x02
        let sealed = try AES.GCM.seal(
            plaintext,
            using: SymmetricKey(data: keyData),
            nonce: AES.GCM.Nonce(data: nonceBytes),
            authenticating: header
        )
        var packet = header
        packet.append(sealed.ciphertext)
        packet.append(sealed.tag)

        // Apply RFC 9001 header protection
        let sample = Array(packet[(pnOffset + 4)..<(pnOffset + 20)])
        var mask = [UInt8](repeating: 0, count: 16)
        var outLen: size_t = 0
        _ = CCCrypt(
            CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES128), CCOptions(kCCOptionECBMode),
            Array(hpData), 16, nil, sample, 16, &mask, 16, &outLen
        )
        packet[0] ^= (mask[0] & 0x0F)
        packet[pnOffset] ^= mask[1]
        packet[pnOffset + 1] ^= mask[2]
        return packet
    }

    private func hkdfExpand(secret: Data, label: String, length: Int) -> Data {
        let fullLabel = Data(("tls13 " + label).utf8)
        var info = Data([UInt8(length >> 8), UInt8(length & 0xFF), UInt8(fullLabel.count)])
        info.append(fullLabel)
        info.append(contentsOf: [0x00, 0x01])
        return Data(HMAC<SHA256>.authenticationCode(for: info, using: SymmetricKey(data: secret)).prefix(length))
    }

    private func makeTLSHandshake(sni: String, alpn: [String]) -> Data {
        var extensions = Data()
        let sniBytes = Array(sni.utf8)
        let sniListLen = UInt16(3 + sniBytes.count)
        let sniExtLen = UInt16(2 + Int(sniListLen))
        extensions.append(contentsOf: [0x00, 0x00, UInt8(sniExtLen >> 8), UInt8(sniExtLen & 0xFF)])
        extensions.append(contentsOf: [UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF), 0x00])
        extensions.append(contentsOf: [UInt8(sniBytes.count >> 8), UInt8(sniBytes.count & 0xFF)])
        extensions.append(contentsOf: sniBytes)

        var alpnBody = Data()
        for proto in alpn {
            let pbytes = Array(proto.utf8)
            alpnBody.append(UInt8(pbytes.count))
            alpnBody.append(contentsOf: pbytes)
        }
        let alpnExtLen = UInt16(2 + alpnBody.count)
        extensions.append(contentsOf: [0x00, 0x10, UInt8(alpnExtLen >> 8), UInt8(alpnExtLen & 0xFF)])
        extensions.append(contentsOf: [UInt8(alpnBody.count >> 8), UInt8(alpnBody.count & 0xFF)])
        extensions.append(alpnBody)

        var body = Data([0x03, 0x03])
        body.append(Data(repeating: 0x11, count: 32))
        body.append(0x00)
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01, 0x01, 0x00])
        body.append(contentsOf: [UInt8(extensions.count >> 8), UInt8(extensions.count & 0xFF)])
        body.append(extensions)

        var handshake = Data([0x01, 0x00, UInt8(body.count >> 8), UInt8(body.count & 0xFF)])
        handshake.append(body)
        return handshake
    }
}
