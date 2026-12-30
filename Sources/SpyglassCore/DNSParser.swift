import Darwin
import Foundation

public struct DNSQuestion: Sendable, Equatable, Codable {
    public let name: String
    public let qtype: String
}

public struct DNSAnswer: Sendable, Equatable, Codable {
    public let name: String
    public let rtype: String
    public let ttl: UInt32
    public let value: String
}

public struct DNSMessage: Sendable, Equatable, Codable {
    public let transactionId: UInt16
    public let isResponse: Bool
    public let rcode: String
    public let questions: [DNSQuestion]
    public let answers: [DNSAnswer]
}

public enum DNSParser {
    private static let typeNames: [UInt16: String] = [
        1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
        15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
        64: "SVCB", 65: "HTTPS", 255: "ANY"
    ]

    private static let rcodeNames: [UInt16: String] = [
        0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL",
        3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"
    ]

    public static func parse(_ data: Data, isTCP: Bool = false) -> DNSMessage? {
        guard let msg = extractDNSBytes(data, isTCP: isTCP) else { return nil }
        let txId = u16BE(msg, 0)
        let flags = u16BE(msg, 2)
        let qdCount = Int(u16BE(msg, 4))
        let anCount = Int(u16BE(msg, 6))
        guard qdCount <= 64, anCount <= 128, qdCount > 0 || anCount > 0 else { return nil }

        guard let (questions, afterQuestions) = parseQuestions(msg, count: qdCount, start: 12) else {
            return nil
        }
        let answers = parseAnswers(msg, count: anCount, start: afterQuestions)
        guard !questions.isEmpty || !answers.isEmpty else { return nil }

        return DNSMessage(
            transactionId: txId,
            isResponse: (flags & 0x8000) != 0,
            rcode: rcodeNames[flags & 0x000F] ?? "RCODE\(flags & 0x000F)",
            questions: questions,
            answers: answers
        )
    }

    private static func extractDNSBytes(_ data: Data, isTCP: Bool) -> [UInt8]? {
        let bytes = Array(data)
        if !isTCP {
            return bytes.count >= 12 ? bytes : nil
        }
        guard bytes.count >= 14 else { return nil }
        let declaredLen = Int(u16BE(bytes, 0))
        guard declaredLen >= 12, bytes.count >= 2 + declaredLen else { return nil }
        return Array(bytes[2...])
    }

    private static func parseQuestions(_ msg: [UInt8], count: Int, start: Int) -> ([DNSQuestion], Int)? {
        var cursor = start
        var questions: [DNSQuestion] = []
        questions.reserveCapacity(min(count, 16))
        for _ in 0..<count {
            guard let (name, nextOffset) = readName(msg, offset: cursor), nextOffset + 4 <= msg.count else {
                return nil
            }
            let qtype = u16BE(msg, nextOffset)
            cursor = nextOffset + 4
            if !name.isEmpty {
                questions.append(DNSQuestion(name: name, qtype: typeNames[qtype] ?? "TYPE\(qtype)"))
            }
        }
        return (questions, cursor)
    }

    private static func parseAnswers(_ msg: [UInt8], count: Int, start: Int) -> [DNSAnswer] {
        var cursor = start
        var answers: [DNSAnswer] = []
        answers.reserveCapacity(min(count, 16))
        for _ in 0..<count {
            guard let (name, nextOffset) = readName(msg, offset: cursor), nextOffset + 10 <= msg.count else {
                break
            }
            let rtype = u16BE(msg, nextOffset)
            let ttl = u32BE(msg, nextOffset + 4)
            let rdLength = Int(u16BE(msg, nextOffset + 8))
            let rdataStart = nextOffset + 10
            guard rdataStart + rdLength <= msg.count else { break }

            let value = parseRData(msg, rtype: rtype, offset: rdataStart, length: rdLength)
            answers.append(DNSAnswer(name: name, rtype: typeNames[rtype] ?? "TYPE\(rtype)", ttl: ttl, value: value))
            cursor = rdataStart + rdLength
        }
        return answers
    }

    private static func readName(_ msg: [UInt8], offset: Int) -> (String, Int)? {
        var labels: [String] = []
        var pos = offset
        var jumped = false
        var endOffset = offset
        var jumps = 0

        while pos < msg.count {
            let len = Int(msg[pos])
            if len == 0 {
                if !jumped { endOffset = pos + 1 }
                break
            }
            if (len & 0xC0) == 0xC0 {
                guard pos + 1 < msg.count, jumps < 16 else { return nil }
                let pointer = Int(((UInt16(len & 0x3F)) << 8) | UInt16(msg[pos + 1]))
                guard pointer < msg.count else { return nil }
                if !jumped {
                    endOffset = pos + 2
                    jumped = true
                }
                jumps += 1
                pos = pointer
                continue
            }
            guard (len & 0xC0) == 0, pos + 1 + len <= msg.count, labels.count < 128 else { return nil }
            let slice = Array(msg[(pos + 1)..<(pos + 1 + len)])
            labels.append(String(bytes: slice, encoding: .utf8) ?? "")
            pos += 1 + len
            if !jumped { endOffset = pos }
        }
        return (labels.joined(separator: "."), endOffset)
    }

    private static func parseRData(_ msg: [UInt8], rtype: UInt16, offset: Int, length: Int) -> String {
        switch rtype {
        case 1:
            return parseIPv4RData(msg, offset: offset, length: length)
        case 28:
            return parseIPv6RData(msg, offset: offset, length: length)
        case 2, 5, 12:
            return readName(msg, offset: offset)?.0 ?? "(\(length)B)"
        case 15:
            guard length >= 3 else { return "(\(length)B)" }
            let pref = u16BE(msg, offset)
            return "\(pref) \(readName(msg, offset: offset + 2)?.0 ?? "")"
        case 16:
            return parseTXTRData(msg, offset: offset, length: length)
        case 33:
            guard length >= 7 else { return "(\(length)B)" }
            return "\(readName(msg, offset: offset + 6)?.0 ?? ""):\(u16BE(msg, offset + 4))"
        default:
            return "(\(length)B)"
        }
    }

    private static func parseIPv4RData(_ msg: [UInt8], offset: Int, length: Int) -> String {
        guard length == 4 else { return "(\(length)B)" }
        return "\(msg[offset]).\(msg[offset + 1]).\(msg[offset + 2]).\(msg[offset + 3])"
    }

    private static func parseIPv6RData(_ msg: [UInt8], offset: Int, length: Int) -> String {
        guard length == 16 else { return "(\(length)B)" }
        var addr = in6_addr()
        _ = msg.withUnsafeBytes { raw in
            memcpy(&addr, raw.baseAddress!.advanced(by: offset), 16)
        }
        var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &out, socklen_t(INET6_ADDRSTRLEN)) != nil else { return "::" }
        let utf8 = out.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(bytes: utf8, encoding: .utf8) ?? "::"
    }

    private static func parseTXTRData(_ msg: [UInt8], offset: Int, length: Int) -> String {
        var parts: [String] = []
        var cur = offset
        let end = offset + length
        while cur < end {
            let tlen = Int(msg[cur])
            cur += 1
            guard cur + tlen <= end else { break }
            let slice = Array(msg[cur..<(cur + tlen)])
            parts.append(String(bytes: slice, encoding: .utf8) ?? "")
            cur += tlen
        }
        let joined = parts.joined(separator: " ")
        return joined.count > 200 ? String(joined.prefix(200)) + "…" : joined
    }

    private static func u16BE(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    private static func u32BE(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }
}
