import Foundation
@testable import SpyglassCore
import XCTest

final class ProtocolInspectorsTests: XCTestCase {
    func testParsesDNSResponseWithCompressionPointer() {
        // Response for "api.github.com" A -> 140.82.121.6 using name pointer 0xC0 0x0C
        var dns = Data([
            0x12, 0x34, // txid
            0x81, 0x80, // standard response, NOERROR
            0x00, 0x01, // 1 question
            0x00, 0x01, // 1 answer
            0x00, 0x00,
            0x00, 0x00
        ])
        dns.append(contentsOf: [3] + Array("api".utf8))
        dns.append(contentsOf: [6] + Array("github".utf8))
        dns.append(contentsOf: [3] + Array("com".utf8) + [0])
        dns.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // QTYPE=A, QCLASS=IN
        // Answer pointing back to offset 12 (0x0C)
        dns.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01])
        dns.append(contentsOf: [0x00, 0x00, 0x00, 0x3C]) // TTL 60
        dns.append(contentsOf: [0x00, 0x04, 140, 82, 121, 6])

        let parsed = ProtocolInspectors.parseDNS(dns)
        XCTAssertNotNil(parsed)
        XCTAssertEqual(parsed?.isResponse, true)
        XCTAssertEqual(parsed?.rcode, "NOERROR")
        XCTAssertEqual(parsed?.questions.first?.name, "api.github.com")
        XCTAssertEqual(parsed?.answers.first?.name, "api.github.com")
        XCTAssertEqual(parsed?.answers.first?.rtype, "A")
        XCTAssertEqual(parsed?.answers.first?.value, "140.82.121.6")
        XCTAssertEqual(parsed?.answers.first?.ttl, 60)
    }

    func testRejectsCyclicDNSCompressionPointer() {
        let cyclic = Data([
            0x00, 0x01, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0xC0, 0x0C, // self-referencing pointer loop
            0x00, 0x01, 0x00, 0x01
        ])
        XCTAssertNil(ProtocolInspectors.parseDNS(cyclic))
    }

    func testParsesTLS13ClientHelloSNIAndALPN() {
        let hello = makeTLSClientHello(sni: "api.anthropic.com", alpn: ["h2", "http/1.1"])
        let parsed = ProtocolInspectors.parseTLSClientHello(hello)
        XCTAssertNotNil(parsed)
        XCTAssertEqual(parsed?.version, "TLS 1.3")
        XCTAssertEqual(parsed?.sni, "api.anthropic.com")
        XCTAssertEqual(parsed?.alpn, ["h2", "http/1.1"])
        XCTAssertEqual(parsed?.cipherSuiteCount, 2)
    }

    func testParsesHTTPRequestAndResponse() {
        let rawReq = Data(
            "POST /v1/events HTTP/1.1\r\nHost: local.dev:8080\r\nContent-Type: application/json\r\nUser-Agent: SpyglassTest/1.0\r\n\r\n{\"ok\":true}".utf8
        )
        let req = ProtocolInspectors.parseHTTPRequest(rawReq)
        XCTAssertEqual(req?.method, "POST")
        XCTAssertEqual(req?.path, "/v1/events")
        XCTAssertEqual(req?.host, "local.dev:8080")
        XCTAssertEqual(req?.contentType, "application/json")
        XCTAssertEqual(req?.bodyPreview, "{\"ok\":true}")

        let rawRes = Data(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"id\":1234}".utf8
        )
        let res = ProtocolInspectors.parseHTTPResponse(rawRes)
        XCTAssertEqual(res?.statusCode, 201)
        XCTAssertEqual(res?.reason, "Created")
        XCTAssertEqual(res?.contentLength, 11)
        XCTAssertEqual(res?.bodyPreview, "{\"id\":1234}")
    }

    func testDetectsQUICv1Andv2InitialPackets() {
        let quicV1 = Data([0xC0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01])
        let parsedV1 = ProtocolInspectors.parseQUIC(quicV1)
        XCTAssertEqual(parsedV1?.version, "QUICv1")
        XCTAssertEqual(parsedV1?.packetType, "Initial")

        let quicV2 = Data([0xD0, 0x6B, 0x33, 0x43, 0xCF, 0x08, 0x01])
        let parsedV2 = ProtocolInspectors.parseQUIC(quicV2)
        XCTAssertEqual(parsedV2?.version, "QUICv2")
        XCTAssertEqual(parsedV2?.packetType, "Initial")

        XCTAssertNil(ProtocolInspectors.parseQUIC(Data([0x00, 0x01, 0x02, 0x03, 0x04, 0x05])))
    }

    private func makeTLSClientHello(sni: String, alpn: [String]) -> Data {
        var extensions = Data()
        // SNI extension (0x0000)
        let sniBytes = Array(sni.utf8)
        let sniListLen = UInt16(3 + sniBytes.count)
        let sniExtLen = UInt16(2 + Int(sniListLen))
        extensions.append(contentsOf: [0x00, 0x00, UInt8(sniExtLen >> 8), UInt8(sniExtLen & 0xFF)])
        extensions.append(contentsOf: [UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF), 0x00])
        extensions.append(contentsOf: [UInt8(sniBytes.count >> 8), UInt8(sniBytes.count & 0xFF)])
        extensions.append(contentsOf: sniBytes)

        // ALPN extension (0x0010)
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

        // supported_versions (0x002b) with GREASE + TLS 1.3 + TLS 1.2
        extensions.append(contentsOf: [0x00, 0x2B, 0x00, 0x07, 0x06, 0x1A, 0x1A, 0x03, 0x04, 0x03, 0x03])

        var helloBody = Data()
        helloBody.append(contentsOf: [0x03, 0x03]) // legacy TLS 1.2
        helloBody.append(Data(repeating: 0xAB, count: 32)) // random
        helloBody.append(0x00) // session id len
        helloBody.append(contentsOf: [0x00, 0x04, 0x13, 0x01, 0x13, 0x02]) // 2 cipher suites
        helloBody.append(contentsOf: [0x01, 0x00]) // 1 compression method
        helloBody.append(contentsOf: [UInt8(extensions.count >> 8), UInt8(extensions.count & 0xFF)])
        helloBody.append(extensions)

        var handshake = Data([0x01])
        handshake.append(contentsOf: [
            UInt8((helloBody.count >> 16) & 0xFF),
            UInt8((helloBody.count >> 8) & 0xFF),
            UInt8(helloBody.count & 0xFF)
        ])
        handshake.append(helloBody)

        var record = Data([0x16, 0x03, 0x01])
        record.append(contentsOf: [UInt8(handshake.count >> 8), UInt8(handshake.count & 0xFF)])
        record.append(handshake)
        return record
    }
}
