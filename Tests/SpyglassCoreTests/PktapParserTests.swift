import Foundation
@testable import SpyglassCore
import XCTest

final class PktapParserTests: XCTestCase {
    func testParsesPktapV1EthernetIPv4TCPOutbound() {
        let tcpPayload = Data("hello-spyglass".utf8)
        let frame = TestPacketBuilder.ethernetIPv4TCP(
            srcIP: [192, 168, 1, 10],
            dstIP: [140, 82, 121, 6],
            srcPort: 54321,
            dstPort: 443,
            flags: 0x18,
            payload: tcpPayload
        )
        let packet = TestPacketBuilder.wrapPktapV1(
            innerDLT: PktapParser.dltEN10MB,
            ifname: "en0",
            flags: PktapParser.flagDirOut,
            pid: 4242,
            comm: "nsurlsessiond",
            epid: 999,
            ecomm: "Safari",
            payload: frame
        )

        let parsed = PktapParser.parse(
            data: packet,
            dlt: PktapParser.dltPktapDarwin,
            timestamp: 1_700_000_000.5,
            wireLength: packet.count
        )

        XCTAssertNotNil(parsed)
        XCTAssertEqual(parsed?.interfaceName, "en0")
        XCTAssertEqual(parsed?.direction, .outbound)
        XCTAssertEqual(parsed?.pid, 4242)
        XCTAssertEqual(parsed?.processName, "nsurlsessiond")
        XCTAssertEqual(parsed?.effectivePid, 999)
        XCTAssertEqual(parsed?.effectiveProcessName, "Safari")
        XCTAssertEqual(parsed?.srcIP, "192.168.1.10")
        XCTAssertEqual(parsed?.dstIP, "140.82.121.6")
        XCTAssertEqual(parsed?.localIP, "192.168.1.10")
        XCTAssertEqual(parsed?.remoteIP, "140.82.121.6")
        XCTAssertEqual(parsed?.localPort, 54321)
        XCTAssertEqual(parsed?.remotePort, 443)
        XCTAssertEqual(parsed?.transport, .tcp)
        XCTAssertEqual(parsed?.tcpFlags, [.psh, .ack])
        XCTAssertEqual(parsed?.payload, tcpPayload)
        XCTAssertEqual(parsed?.wireLength, frame.count)
    }

    func testParsesPktapV1LoopbackInboundInvertsLocalAndRemote() {
        let udpPayload = Data([1, 2, 3, 4])
        let ipUdp = TestPacketBuilder.ipv4UDP(
            srcIP: [127, 0, 0, 1],
            dstIP: [127, 0, 0, 1],
            srcPort: 53000,
            dstPort: 8080,
            payload: udpPayload
        )
        let loopback = TestPacketBuilder.wrapLoopbackNull(af: UInt32(AF_INET), payload: ipUdp)
        let packet = TestPacketBuilder.wrapPktapV1(
            innerDLT: PktapParser.dltNull,
            ifname: "lo0",
            flags: PktapParser.flagDirIn,
            pid: 777,
            comm: "node",
            epid: -1,
            ecomm: "",
            payload: loopback
        )

        let parsed = PktapParser.parse(
            data: packet,
            dlt: PktapParser.dltPktapDarwin,
            timestamp: 100.0,
            wireLength: packet.count
        )

        XCTAssertEqual(parsed?.direction, .inbound)
        XCTAssertEqual(parsed?.interfaceName, "lo0")
        XCTAssertEqual(parsed?.localPort, 8080)
        XCTAssertEqual(parsed?.remotePort, 53000)
        XCTAssertEqual(parsed?.transport, .udp)
        XCTAssertEqual(parsed?.payload, udpPayload)
    }

    func testParsesPktapV2HeaderWithUtunInterface() {
        let payload = Data("ping".utf8)
        let ipUdp = TestPacketBuilder.ipv4UDP(
            srcIP: [10, 0, 0, 2],
            dstIP: [1, 1, 1, 1],
            srcPort: 60000,
            dstPort: 53,
            payload: payload
        )
        let tunFrame = TestPacketBuilder.wrapLoopbackNull(af: UInt32(AF_INET), payload: ipUdp)
        let packet = TestPacketBuilder.wrapPktapV2(
            innerDLT: UInt16(PktapParser.dltNull),
            ifname: "utun4",
            flags: PktapParser.flagDirOut | PktapParser.flagV2Hdr,
            pid: 314,
            comm: "mDNSResponder",
            epid: 500,
            ecomm: "curl",
            payload: tunFrame
        )

        let parsed = PktapParser.parse(
            data: packet,
            dlt: PktapParser.dltPktapDarwin,
            timestamp: 200.0,
            wireLength: packet.count
        )

        XCTAssertEqual(parsed?.interfaceName, "utun4")
        XCTAssertEqual(parsed?.direction, .outbound)
        XCTAssertEqual(parsed?.pid, 314)
        XCTAssertEqual(parsed?.processName, "mDNSResponder")
        XCTAssertEqual(parsed?.effectivePid, 500)
        XCTAssertEqual(parsed?.effectiveProcessName, "curl")
        XCTAssertEqual(parsed?.remoteIP, "1.1.1.1")
        XCTAssertEqual(parsed?.remotePort, 53)
    }

    func testParsesIPv6WithVLANAndHopByHopExtensionHeader() {
        let body = Data("v6-data".utf8)
        let frame = TestPacketBuilder.ethernetVLANIPv6HopByHopTCP(
            srcPort: 44444,
            dstPort: 8443,
            payload: body
        )
        let parsed = PktapParser.parse(
            data: frame,
            dlt: PktapParser.dltEN10MB,
            timestamp: 300.0,
            wireLength: frame.count,
            fallbackInterface: "en0"
        )

        XCTAssertEqual(parsed?.ipVersion, 6)
        XCTAssertEqual(parsed?.srcIP, "2001:db8::1")
        XCTAssertEqual(parsed?.dstIP, "2001:db8::2")
        XCTAssertEqual(parsed?.transport, .tcp)
        XCTAssertEqual(parsed?.dstPort, 8443)
        XCTAssertEqual(parsed?.payload, body)
    }

    func testRejectsMalformedAndTruncatedPacketsSafely() {
        XCTAssertNil(PktapParser.parse(data: Data(), dlt: PktapParser.dltPktapDarwin, timestamp: 0, wireLength: 0))
        XCTAssertNil(PktapParser.parse(data: Data(repeating: 0, count: 20), dlt: PktapParser.dltPktapDarwin, timestamp: 0, wireLength: 20))
        XCTAssertNil(PktapParser.parse(data: Data(repeating: 0xFF, count: 160), dlt: PktapParser.dltPktapDarwin, timestamp: 0, wireLength: 160))
    }
}

enum TestPacketBuilder {
    static func wrapPktapV1(
        innerDLT: UInt32,
        ifname: String,
        flags: UInt32,
        pid: Int32,
        comm: String,
        epid: Int32,
        ecomm: String,
        payload: Data
    ) -> Data {
        var hdr = Data(repeating: 0, count: 156)
        writeU32LE(&hdr, offset: 0, value: 156)
        writeU32LE(&hdr, offset: 4, value: PktapParser.typeNextPacket)
        writeU32LE(&hdr, offset: 8, value: innerDLT)
        writeCString(&hdr, offset: 12, value: ifname, maxLen: 24)
        writeU32LE(&hdr, offset: 36, value: flags)
        writeU32LE(&hdr, offset: 52, value: UInt32(bitPattern: pid))
        writeCString(&hdr, offset: 56, value: comm, maxLen: 17)
        writeU32LE(&hdr, offset: 84, value: UInt32(bitPattern: epid))
        writeCString(&hdr, offset: 88, value: ecomm, maxLen: 17)
        return hdr + payload
    }

    static func wrapPktapV2(
        innerDLT: UInt16,
        ifname: String,
        flags: UInt32,
        pid: Int32,
        comm: String,
        epid: Int32,
        ecomm: String,
        payload: Data
    ) -> Data {
        var hdr = Data(repeating: 0, count: 40)
        let ifOff = UInt8(hdr.count)
        hdr.append(contentsOf: ifname.utf8)
        hdr.append(0)
        let commOff = UInt8(hdr.count)
        hdr.append(contentsOf: comm.utf8)
        hdr.append(0)
        let ecommOff = UInt8(hdr.count)
        hdr.append(contentsOf: ecomm.utf8)
        hdr.append(0)

        hdr[0] = UInt8(hdr.count)
        hdr[3] = ifOff
        hdr[4] = commOff
        hdr[5] = ecommOff
        hdr[6] = UInt8(innerDLT & 0xFF)
        hdr[7] = UInt8(innerDLT >> 8)
        writeU32LE(&hdr, offset: 28, value: UInt32(bitPattern: pid))
        writeU32LE(&hdr, offset: 32, value: UInt32(bitPattern: epid))
        writeU32LE(&hdr, offset: 36, value: flags)
        return hdr + payload
    }

    static func wrapLoopbackNull(af family: UInt32, payload: Data) -> Data {
        var prefix = Data(repeating: 0, count: 4)
        writeU32LE(&prefix, offset: 0, value: family)
        return prefix + payload
    }

    static func ethernetIPv4TCP(
        srcIP: [UInt8],
        dstIP: [UInt8],
        srcPort: UInt16,
        dstPort: UInt16,
        flags: UInt8,
        payload: Data
    ) -> Data {
        var eth = Data(repeating: 0, count: 14)
        eth[12] = 0x08
        eth[13] = 0x00

        var tcp = Data(repeating: 0, count: 20)
        tcp[0] = UInt8(srcPort >> 8)
        tcp[1] = UInt8(srcPort & 0xFF)
        tcp[2] = UInt8(dstPort >> 8)
        tcp[3] = UInt8(dstPort & 0xFF)
        tcp[12] = 0x50
        tcp[13] = flags

        let totalLen = UInt16(20 + tcp.count + payload.count)
        var ipv4 = Data(repeating: 0, count: 20)
        ipv4[0] = 0x45
        ipv4[2] = UInt8(totalLen >> 8)
        ipv4[3] = UInt8(totalLen & 0xFF)
        ipv4[9] = 6
        for idx in 0..<4 {
            ipv4[12 + idx] = srcIP[idx]
            ipv4[16 + idx] = dstIP[idx]
        }
        return eth + ipv4 + tcp + payload
    }

    static func ipv4UDP(
        srcIP: [UInt8],
        dstIP: [UInt8],
        srcPort: UInt16,
        dstPort: UInt16,
        payload: Data
    ) -> Data {
        let udpLen = UInt16(8 + payload.count)
        var udp = Data(repeating: 0, count: 8)
        udp[0] = UInt8(srcPort >> 8)
        udp[1] = UInt8(srcPort & 0xFF)
        udp[2] = UInt8(dstPort >> 8)
        udp[3] = UInt8(dstPort & 0xFF)
        udp[4] = UInt8(udpLen >> 8)
        udp[5] = UInt8(udpLen & 0xFF)

        let totalLen = UInt16(20 + udp.count + payload.count)
        var ipv4 = Data(repeating: 0, count: 20)
        ipv4[0] = 0x45
        ipv4[2] = UInt8(totalLen >> 8)
        ipv4[3] = UInt8(totalLen & 0xFF)
        ipv4[9] = 17
        for idx in 0..<4 {
            ipv4[12 + idx] = srcIP[idx]
            ipv4[16 + idx] = dstIP[idx]
        }
        return ipv4 + udp + payload
    }

    static func ethernetVLANIPv6HopByHopTCP(srcPort: UInt16, dstPort: UInt16, payload: Data) -> Data {
        var eth = Data(repeating: 0, count: 18)
        eth[12] = 0x81
        eth[13] = 0x00
        eth[16] = 0x86
        eth[17] = 0xDD

        var hopByHop = Data(repeating: 0, count: 8)
        hopByHop[0] = 6 // next header: TCP
        hopByHop[1] = 0 // 8 bytes total

        var tcp = Data(repeating: 0, count: 20)
        tcp[0] = UInt8(srcPort >> 8)
        tcp[1] = UInt8(srcPort & 0xFF)
        tcp[2] = UInt8(dstPort >> 8)
        tcp[3] = UInt8(dstPort & 0xFF)
        tcp[12] = 0x50
        tcp[13] = 0x18

        let payloadLen = UInt16(hopByHop.count + tcp.count + payload.count)
        var ipv6 = Data(repeating: 0, count: 40)
        ipv6[0] = 0x60
        ipv6[4] = UInt8(payloadLen >> 8)
        ipv6[5] = UInt8(payloadLen & 0xFF)
        ipv6[6] = 0 // Hop-by-Hop extension header
        // 2001:db8::1 -> 2001:db8::2
        let srcBytes: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        let dstBytes: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        ipv6.replaceSubrange(8..<24, with: srcBytes)
        ipv6.replaceSubrange(24..<40, with: dstBytes)
        return eth + ipv6 + hopByHop + tcp + payload
    }

    private static func writeU32LE(_ data: inout Data, offset: Int, value: UInt32) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
        data[offset + 2] = UInt8((value >> 16) & 0xFF)
        data[offset + 3] = UInt8((value >> 24) & 0xFF)
    }

    private static func writeCString(_ data: inout Data, offset: Int, value: String, maxLen: Int) {
        let utf8 = Array(value.utf8.prefix(maxLen - 1))
        for (idx, byte) in utf8.enumerated() {
            data[offset + idx] = byte
        }
    }
}
