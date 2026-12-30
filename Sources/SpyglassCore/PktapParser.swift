import Darwin
import Foundation

/// Parses Apple PKTAP (v1 and v2) metadata headers and L2/L3/L4 packet frames.
/// Offsets are verified against Apple XNU bsd/net/pktap.h via Apple clang offsetof().
public enum PktapParser {
    public static let dltNull: UInt32 = 0
    public static let dltEN10MB: UInt32 = 1
    public static let dltRaw: UInt32 = 12
    public static let dltLoop: UInt32 = 108
    public static let dltPktapDarwin: UInt32 = 149
    public static let dltIPv4: UInt32 = 228
    public static let dltIPv6: UInt32 = 229
    public static let dltPktapStandard: UInt32 = 258

    // PKTAP flags verified against Apple XNU bsd/net/pktap.c
    public static let flagDirIn: UInt32 = 0x00000001
    public static let flagDirOut: UInt32 = 0x00000002
    public static let flagRexmit: UInt32 = 0x00008000
    public static let flagV2Hdr: UInt32 = 0x00080000
    public static let typeNextPacket: UInt32 = 1

    public static func parse(
        data: Data,
        dlt: UInt32,
        timestamp: Double,
        wireLength: Int,
        fallbackInterface: String = "unknown"
    ) -> ParsedPacket? {
        data.withUnsafeBytes { raw in
            parse(
                bytes: raw.bindMemory(to: UInt8.self),
                dlt: dlt,
                timestamp: timestamp,
                wireLength: wireLength,
                fallbackInterface: fallbackInterface
            )
        }
    }

    public static func parse(
        bytes: UnsafeBufferPointer<UInt8>,
        dlt: UInt32,
        timestamp: Double,
        wireLength: Int,
        fallbackInterface: String = "unknown"
    ) -> ParsedPacket? {
        guard let meta = extractEnvelope(
            bytes: bytes,
            dlt: dlt,
            wireLength: wireLength,
            fallbackInterface: fallbackInterface
        ) else {
            return nil
        }

        guard let (ipOffset, versionHint) = parseLinkLayer(
            bytes: bytes,
            offset: meta.offset,
            dlt: meta.innerDLT,
            framePreLength: meta.framePreLength
        ) else {
            return nil
        }

        guard let ipInfo = parseIPHeader(bytes: bytes, offset: ipOffset, versionHint: versionHint) else {
            return nil
        }

        guard let layer4 = parseTransport(bytes: bytes, ipInfo: ipInfo) else {
            return nil
        }

        return ParsedPacket(
            timestamp: timestamp,
            wireLength: meta.effectiveWireLength,
            capturedLength: bytes.count - meta.offset,
            interfaceName: meta.interfaceName,
            direction: meta.direction,
            pid: meta.pid,
            processName: meta.processName,
            effectivePid: meta.effectivePid,
            effectiveProcessName: meta.effectiveProcessName,
            pktapFlowId: meta.flowId,
            isRetransmit: meta.isRetransmit,
            ipVersion: ipInfo.version,
            srcIP: ipInfo.srcIP,
            dstIP: ipInfo.dstIP,
            transport: ipInfo.transport,
            srcPort: layer4.srcPort,
            dstPort: layer4.dstPort,
            tcpFlags: layer4.tcpFlags,
            icmpType: layer4.icmpType,
            icmpCode: layer4.icmpCode,
            payload: layer4.payload
        )
    }

    public static func parsePktapMetadata(bytes: UnsafeBufferPointer<UInt8>) -> PktapMetadata? {
        guard bytes.count >= 40 else { return nil }
        let flags = readUInt32LE(bytes, 36)
        return (flags & flagV2Hdr) != 0
            ? parsePktapV2(bytes: bytes, flags: flags)
            : parsePktapV1(bytes: bytes, flags: flags)
    }
}

private extension PktapParser {
    struct Envelope {
        let offset: Int
        let innerDLT: UInt32
        let interfaceName: String
        let direction: PacketDirection
        let pid: Int32
        let processName: String
        let effectivePid: Int32
        let effectiveProcessName: String
        let flowId: UInt32
        let isRetransmit: Bool
        let framePreLength: Int
        let effectiveWireLength: Int
    }

    struct IPHeader {
        let version: UInt8
        let srcIP: String
        let dstIP: String
        let transport: TransportProtocol
        let payloadOffset: Int
        let payloadEnd: Int
    }

    struct TransportInfo {
        let srcPort: UInt16
        let dstPort: UInt16
        let tcpFlags: TCPFlags
        let icmpType: UInt8
        let icmpCode: UInt8
        let payload: Data
    }

    static func extractEnvelope(
        bytes: UnsafeBufferPointer<UInt8>,
        dlt: UInt32,
        wireLength: Int,
        fallbackInterface: String
    ) -> Envelope? {
        if dlt == dltPktapDarwin || dlt == dltPktapStandard {
            guard let meta = parsePktapMetadata(bytes: bytes), meta.headerLength < bytes.count else {
                return nil
            }
            return Envelope(
                offset: meta.headerLength,
                innerDLT: meta.innerDLT,
                interfaceName: meta.interfaceName.isEmpty ? fallbackInterface : meta.interfaceName,
                direction: meta.direction,
                pid: meta.pid,
                processName: meta.processName,
                effectivePid: meta.effectivePid,
                effectiveProcessName: meta.effectiveProcessName,
                flowId: meta.flowId,
                isRetransmit: meta.isRetransmit,
                framePreLength: meta.framePreLength,
                effectiveWireLength: max(0, wireLength - meta.headerLength)
            )
        }
        guard !bytes.isEmpty else { return nil }
        return Envelope(
            offset: 0,
            innerDLT: dlt,
            interfaceName: fallbackInterface,
            direction: .unknown,
            pid: -1,
            processName: "",
            effectivePid: -1,
            effectiveProcessName: "",
            flowId: 0,
            isRetransmit: false,
            framePreLength: 0,
            effectiveWireLength: wireLength
        )
    }

    static func parsePktapV1(bytes: UnsafeBufferPointer<UInt8>, flags: UInt32) -> PktapMetadata? {
        guard bytes.count >= 108 else { return nil }
        let headerLength = Int(readUInt32LE(bytes, 0))
        guard headerLength >= 108, headerLength <= bytes.count else { return nil }
        guard readUInt32LE(bytes, 4) == typeNextPacket else { return nil }

        return PktapMetadata(
            headerLength: headerLength,
            innerDLT: readUInt32LE(bytes, 8),
            interfaceName: readCString(bytes, offset: 12, maxLength: 24),
            flags: flags,
            direction: decodeDirection(flags: flags),
            protocolFamily: readUInt32LE(bytes, 40),
            framePreLength: Int(readUInt32LE(bytes, 44)),
            pid: readInt32LE(bytes, 52),
            processName: readCString(bytes, offset: 56, maxLength: 17),
            effectivePid: readInt32LE(bytes, 84),
            effectiveProcessName: readCString(bytes, offset: 88, maxLength: 17),
            flowId: headerLength >= 112 ? readUInt32LE(bytes, 108) : 0,
            serviceClass: readUInt32LE(bytes, 76)
        )
    }

    static func parsePktapV2(bytes: UnsafeBufferPointer<UInt8>, flags: UInt32) -> PktapMetadata? {
        let headerLength = Int(bytes[0])
        guard headerLength >= 40, headerLength <= bytes.count else { return nil }

        let ifname = readV2String(bytes, fieldOffset: Int(bytes[3]), headerLength: headerLength, maxLen: 24)
        let comm = readV2String(bytes, fieldOffset: Int(bytes[4]), headerLength: headerLength, maxLen: 17)
        let ecomm = readV2String(bytes, fieldOffset: Int(bytes[5]), headerLength: headerLength, maxLen: 17)

        return PktapMetadata(
            headerLength: headerLength,
            innerDLT: UInt32(readUInt16LE(bytes, 6)),
            interfaceName: ifname,
            flags: flags,
            direction: decodeDirection(flags: flags),
            protocolFamily: readUInt32LE(bytes, 16),
            framePreLength: Int(readUInt16LE(bytes, 8)),
            pid: readInt32LE(bytes, 28),
            processName: comm,
            effectivePid: readInt32LE(bytes, 32),
            effectiveProcessName: ecomm,
            flowId: readUInt32LE(bytes, 24),
            serviceClass: readUInt32LE(bytes, 20)
        )
    }

    static func readV2String(
        _ bytes: UnsafeBufferPointer<UInt8>,
        fieldOffset: Int,
        headerLength: Int,
        maxLen: Int
    ) -> String {
        guard fieldOffset >= 40, fieldOffset < headerLength else { return "" }
        return readCString(bytes, offset: fieldOffset, maxLength: min(maxLen, headerLength - fieldOffset))
    }

    static func decodeDirection(flags: UInt32) -> PacketDirection {
        if (flags & flagDirOut) != 0 { return .outbound }
        if (flags & flagDirIn) != 0 { return .inbound }
        return .unknown
    }

    static func parseLinkLayer(
        bytes: UnsafeBufferPointer<UInt8>,
        offset: Int,
        dlt: UInt32,
        framePreLength: Int
    ) -> (Int, UInt8)? {
        switch dlt {
        case dltEN10MB:
            return parseEthernet(bytes: bytes, offset: offset)
        case dltNull:
            return parseLoopbackAF(bytes: bytes, offset: offset, networkOrderOnly: false)
        case dltLoop:
            return parseLoopbackAF(bytes: bytes, offset: offset, networkOrderOnly: true)
        case dltRaw:
            return (offset, 0)
        case dltIPv4:
            return (offset, 4)
        case dltIPv6:
            return (offset, 6)
        default:
            let candidate = offset + framePreLength
            guard framePreLength >= 0, candidate < bytes.count else { return nil }
            let version = bytes[candidate] >> 4
            return (version == 4 || version == 6) ? (candidate, version) : nil
        }
    }

    static func parseEthernet(bytes: UnsafeBufferPointer<UInt8>, offset: Int) -> (Int, UInt8)? {
        guard offset + 14 <= bytes.count else { return nil }
        var cur = offset + 12
        var etherType = readUInt16BE(bytes, cur)
        cur += 2
        var tags = 0
        while (etherType == 0x8100 || etherType == 0x88A8) && tags < 2 {
            guard cur + 4 <= bytes.count else { return nil }
            etherType = readUInt16BE(bytes, cur + 2)
            cur += 4
            tags += 1
        }
        if etherType == 0x0800 { return (cur, 4) }
        if etherType == 0x86DD { return (cur, 6) }
        return nil
    }

    static func parseLoopbackAF(
        bytes: UnsafeBufferPointer<UInt8>,
        offset: Int,
        networkOrderOnly: Bool
    ) -> (Int, UInt8)? {
        guard offset + 4 <= bytes.count else { return nil }
        let afNet = readUInt32BE(bytes, offset)
        let afHost = networkOrderOnly ? afNet : readUInt32LE(bytes, offset)
        if afHost == UInt32(AF_INET) || afNet == UInt32(AF_INET) {
            return (offset + 4, 4)
        }
        let ipv6Families: Set<UInt32> = [UInt32(AF_INET6), 24, 28]
        if ipv6Families.contains(afHost) || ipv6Families.contains(afNet) {
            return (offset + 4, 6)
        }
        return nil
    }

    static func parseIPHeader(
        bytes: UnsafeBufferPointer<UInt8>,
        offset: Int,
        versionHint: UInt8
    ) -> IPHeader? {
        guard offset < bytes.count else { return nil }
        let version = bytes[offset] >> 4
        if versionHint != 0 && version != versionHint { return nil }
        if version == 4 { return parseIPv4(bytes: bytes, offset: offset) }
        if version == 6 { return parseIPv6(bytes: bytes, offset: offset) }
        return nil
    }

    static func parseIPv4(bytes: UnsafeBufferPointer<UInt8>, offset: Int) -> IPHeader? {
        guard offset + 20 <= bytes.count else { return nil }
        let ihl = Int(bytes[offset] & 0x0F) * 4
        guard ihl >= 20, offset + ihl <= bytes.count else { return nil }

        let totalLen = Int(readUInt16BE(bytes, offset + 2))
        // TSO/offloaded outbound frames on macOS may report totalLen == 0.
        let packetEnd = totalLen >= ihl ? min(bytes.count, offset + totalLen) : bytes.count

        return IPHeader(
            version: 4,
            srcIP: formatIPv4(bytes, offset + 12),
            dstIP: formatIPv4(bytes, offset + 16),
            transport: decodeTransport(bytes[offset + 9]),
            payloadOffset: offset + ihl,
            payloadEnd: packetEnd
        )
    }

    static func parseIPv6(bytes: UnsafeBufferPointer<UInt8>, offset: Int) -> IPHeader? {
        guard offset + 40 <= bytes.count else { return nil }
        let payloadLength = Int(readUInt16BE(bytes, offset + 4))
        var nextHeader = bytes[offset + 6]
        var cur = offset + 40
        let packetEnd = payloadLength > 0 ? min(bytes.count, cur + payloadLength) : bytes.count

        for _ in 0..<8 where cur < packetEnd {
            if nextHeader == 0 || nextHeader == 43 || nextHeader == 60 {
                guard cur + 2 <= packetEnd else { return nil }
                let extLen = (Int(bytes[cur + 1]) + 1) * 8
                guard cur + extLen <= packetEnd else { return nil }
                nextHeader = bytes[cur]
                cur += extLen
            } else if nextHeader == 44 {
                guard cur + 8 <= packetEnd else { return nil }
                nextHeader = bytes[cur]
                cur += 8
            } else {
                break
            }
        }

        return IPHeader(
            version: 6,
            srcIP: formatIPv6(bytes, offset + 8),
            dstIP: formatIPv6(bytes, offset + 24),
            transport: decodeTransport(nextHeader),
            payloadOffset: cur,
            payloadEnd: packetEnd
        )
    }

    static func parseTransport(bytes: UnsafeBufferPointer<UInt8>, ipInfo: IPHeader) -> TransportInfo? {
        let start = ipInfo.payloadOffset
        let end = min(bytes.count, ipInfo.payloadEnd)
        guard start <= end else { return nil }

        switch ipInfo.transport {
        case .tcp:
            guard end - start >= 20 else { return nil }
            let headerLen = Int(bytes[start + 12] >> 4) * 4
            guard headerLen >= 20, start + headerLen <= end else { return nil }
            return TransportInfo(
                srcPort: readUInt16BE(bytes, start),
                dstPort: readUInt16BE(bytes, start + 2),
                tcpFlags: TCPFlags(rawValue: bytes[start + 13]),
                icmpType: 0,
                icmpCode: 0,
                payload: copyPayloadSlice(bytes, from: start + headerLen, to: end)
            )
        case .udp:
            guard end - start >= 8 else { return nil }
            let udpLen = Int(readUInt16BE(bytes, start + 4))
            let udpEnd = udpLen >= 8 ? min(end, start + udpLen) : end
            return TransportInfo(
                srcPort: readUInt16BE(bytes, start),
                dstPort: readUInt16BE(bytes, start + 2),
                tcpFlags: [],
                icmpType: 0,
                icmpCode: 0,
                payload: copyPayloadSlice(bytes, from: start + 8, to: udpEnd)
            )
        case .icmp, .icmpv6:
            let icmpType: UInt8 = end - start >= 1 ? bytes[start] : 0
            let icmpCode: UInt8 = end - start >= 2 ? bytes[start + 1] : 0
            return TransportInfo(
                srcPort: 0,
                dstPort: 0,
                tcpFlags: [],
                icmpType: icmpType,
                icmpCode: icmpCode,
                payload: copyPayloadSlice(bytes, from: start, to: end)
            )
        case .other:
            return TransportInfo(
                srcPort: 0,
                dstPort: 0,
                tcpFlags: [],
                icmpType: 0,
                icmpCode: 0,
                payload: copyPayloadSlice(bytes, from: start, to: end)
            )
        }
    }

    static func copyPayloadSlice(_ bytes: UnsafeBufferPointer<UInt8>, from start: Int, to end: Int) -> Data {
        let count = max(0, min(end - start, 4096))
        guard count > 0, let base = bytes.baseAddress else { return Data() }
        return Data(bytes: base.advanced(by: start), count: count)
    }

    static func decodeTransport(_ num: UInt8) -> TransportProtocol {
        switch num {
        case 6: return .tcp
        case 17: return .udp
        case 1: return .icmp
        case 58: return .icmpv6
        default: return .other(num)
        }
    }

    static func formatIPv4(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> String {
        "\(bytes[offset]).\(bytes[offset + 1]).\(bytes[offset + 2]).\(bytes[offset + 3])"
    }

    static func formatIPv6(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> String {
        guard let base = bytes.baseAddress else { return "::" }
        var addr = in6_addr()
        memcpy(&addr, base.advanced(by: offset), 16)
        var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &out, socklen_t(INET6_ADDRSTRLEN)) != nil else {
            return "::"
        }
        let utf8 = out.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(bytes: utf8, encoding: .utf8) ?? "::"
    }

    static func readUInt16LE(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> UInt16 {
        UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
    }

    static func readUInt16BE(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    static func readUInt32LE(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    static func readUInt32BE(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    static func readInt32LE(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> Int32 {
        Int32(bitPattern: readUInt32LE(bytes, offset))
    }

    static func readCString(_ bytes: UnsafeBufferPointer<UInt8>, offset: Int, maxLength: Int) -> String {
        let end = min(bytes.count, offset + maxLength)
        guard offset < end else { return "" }
        var slice: [UInt8] = []
        slice.reserveCapacity(end - offset)
        for index in offset..<end {
            let charByte = bytes[index]
            if charByte == 0 { break }
            slice.append(charByte)
        }
        return String(bytes: slice, encoding: .utf8) ?? ""
    }
}
