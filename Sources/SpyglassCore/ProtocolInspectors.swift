import Foundation

public struct TLSClientHelloInfo: Sendable, Equatable, Codable {
    public let version: String
    public let sni: String?
    public let alpn: [String]
    public let cipherSuiteCount: Int
}

public struct HTTPRequestInfo: Sendable, Equatable, Codable {
    public let method: String
    public let path: String
    public let version: String
    public let host: String?
    public let userAgent: String?
    public let contentType: String?
    public let headers: [String: String]
    public let bodyPreview: String?
}

public struct HTTPResponseInfo: Sendable, Equatable, Codable {
    public let version: String
    public let statusCode: Int
    public let reason: String
    public let contentType: String?
    public let contentLength: Int?
    public let headers: [String: String]
    public let bodyPreview: String?
}

public struct QUICInfo: Sendable, Equatable, Codable {
    public let version: String
    public let packetType: String
    public let sni: String?
    public let alpn: [String]

    public init(version: String, packetType: String, sni: String? = nil, alpn: [String] = []) {
        self.version = version
        self.packetType = packetType
        self.sni = sni
        self.alpn = alpn
    }
}

public enum ProtocolInspectors {
    private static let tlsVersions: [UInt16: String] = [
        0x0300: "SSL 3.0",
        0x0301: "TLS 1.0",
        0x0302: "TLS 1.1",
        0x0303: "TLS 1.2",
        0x0304: "TLS 1.3"
    ]

    private static let httpMethods: Set<String> = [
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"
    ]

    public static func parseDNS(_ data: Data, isTCP: Bool = false) -> DNSMessage? {
        DNSParser.parse(data, isTCP: isTCP)
    }

    // MARK: TLS ClientHello

    public static func parseTLSClientHello(_ data: Data) -> TLSClientHelloInfo? {
        let bytes = Array(data)
        guard bytes.count >= 44, bytes[0] == 0x16, bytes[1] == 0x03, bytes[2] <= 0x04 else {
            return nil
        }
        let recordEnd = min(bytes.count, 5 + Int(u16BE(bytes, 3)))
        guard recordEnd >= 44, bytes[5] == 0x01 else { return nil }

        let legacyVer = u16BE(bytes, 9)
        guard let (extStart, cipherCount) = skipClientHelloFixedFields(bytes, recordEnd: recordEnd) else {
            return nil
        }

        let parsedExt = parseTLSExtensions(bytes, offset: extStart, recordEnd: recordEnd)
        let version = parsedExt.version ?? tlsVersionString(legacyVer)

        return TLSClientHelloInfo(
            version: version,
            sni: parsedExt.sni,
            alpn: parsedExt.alpn,
            cipherSuiteCount: cipherCount
        )
    }

    private static func skipClientHelloFixedFields(_ bytes: [UInt8], recordEnd: Int) -> (Int, Int)? {
        var pos = 43
        guard pos < recordEnd else { return nil }
        pos += 1 + Int(bytes[pos])

        guard pos + 2 <= recordEnd else { return nil }
        let cipherSuitesLen = Int(u16BE(bytes, pos))
        guard cipherSuitesLen >= 2, cipherSuitesLen % 2 == 0 else { return nil }
        pos += 2 + cipherSuitesLen

        guard pos + 1 <= recordEnd else { return nil }
        pos += 1 + Int(bytes[pos])
        return (pos, cipherSuitesLen / 2)
    }

    private struct TLSExtensionsResult {
        var sni: String?
        var alpn: [String] = []
        var version: String?
    }

    private static func parseTLSExtensions(_ bytes: [UInt8], offset: Int, recordEnd: Int) -> TLSExtensionsResult {
        var result = TLSExtensionsResult()
        guard offset + 2 <= recordEnd else { return result }
        let extTotalLen = Int(u16BE(bytes, offset))
        var pos = offset + 2
        let extEnd = min(recordEnd, pos + extTotalLen)

        while pos + 4 <= extEnd {
            let extType = u16BE(bytes, pos)
            let extLen = Int(u16BE(bytes, pos + 2))
            pos += 4
            let dataEnd = min(extEnd, pos + extLen)

            if extType == 0x0000 {
                result.sni = parseSNI(bytes, start: pos, end: dataEnd) ?? result.sni
            } else if extType == 0x0010 {
                result.alpn = parseALPN(bytes, start: pos, end: dataEnd)
            } else if extType == 0x002B {
                result.version = parseSupportedVersions(bytes, start: pos, end: dataEnd) ?? result.version
            }
            pos += extLen
        }
        return result
    }

    private static func parseSNI(_ bytes: [UInt8], start: Int, end: Int) -> String? {
        guard start + 5 <= end, bytes[start + 2] == 0x00 else { return nil }
        let nameLen = Int(u16BE(bytes, start + 3))
        guard nameLen > 0, start + 5 + nameLen <= end else { return nil }
        let host = String(bytes: Array(bytes[(start + 5)..<(start + 5 + nameLen)]), encoding: .utf8)
        return (host?.isEmpty == false) ? host : nil
    }

    private static func parseALPN(_ bytes: [UInt8], start: Int, end: Int) -> [String] {
        guard start + 2 <= end else { return [] }
        let listLen = Int(u16BE(bytes, start))
        var pos = start + 2
        let listEnd = min(end, pos + listLen)
        var protos: [String] = []
        while pos < listEnd {
            let plen = Int(bytes[pos])
            pos += 1
            guard plen > 0, pos + plen <= listEnd else { break }
            if let proto = String(bytes: Array(bytes[pos..<(pos + plen)]), encoding: .utf8) {
                protos.append(proto)
            }
            pos += plen
        }
        return protos
    }

    private static func parseSupportedVersions(_ bytes: [UInt8], start: Int, end: Int) -> String? {
        guard start + 1 <= end else { return nil }
        var pos = start + 1
        let listEnd = min(end, pos + Int(bytes[start]))
        var maxVer: UInt16 = 0
        while pos + 1 < listEnd {
            let ver = u16BE(bytes, pos)
            if (ver & 0x0F0F) != 0x0A0A && ver > maxVer {
                maxVer = ver
            }
            pos += 2
        }
        return maxVer >= 0x0301 ? tlsVersionString(maxVer) : nil
    }

    private static func tlsVersionString(_ ver: UInt16) -> String {
        tlsVersions[ver] ?? String(format: "TLS 0x%04x", ver)
    }

    // MARK: QUIC

    public static func parseQUIC(_ data: Data) -> QUICInfo? {
        QUICParser.inspect(data)
    }

    // MARK: HTTP/1.x

    public static func parseHTTPRequest(_ data: Data) -> HTTPRequestInfo? {
        guard data.count >= 14 else { return nil }
        let firstByte = data[data.startIndex]
        guard firstByte >= 0x41 && firstByte <= 0x5A else { return nil }

        guard let text = decodeHTTPText(data), let lineEnd = text.range(of: "\r\n") else { return nil }
        let parts = text[..<lineEnd.lowerBound].split(separator: " ", maxSplits: 2)
        guard parts.count == 3 else { return nil }

        let method = String(parts[0])
        let path = String(parts[1])
        let version = String(parts[2])
        guard httpMethods.contains(method), version.hasPrefix("HTTP/") else { return nil }

        let (headers, body) = parseHTTPHeadersAndBody(text[lineEnd.upperBound...])
        return HTTPRequestInfo(
            method: method,
            path: path,
            version: version,
            host: headers["Host"] ?? headers["host"],
            userAgent: headers["User-Agent"] ?? headers["user-agent"],
            contentType: headers["Content-Type"] ?? headers["content-type"],
            headers: headers,
            bodyPreview: body
        )
    }

    public static func parseHTTPResponse(_ data: Data) -> HTTPResponseInfo? {
        guard data.count >= 12 else { return nil }
        let idx = data.startIndex
        guard data[idx] == 0x48, data[idx + 1] == 0x54, data[idx + 2] == 0x54,
              data[idx + 3] == 0x50, data[idx + 4] == 0x2F else { return nil }

        guard let text = decodeHTTPText(data), let lineEnd = text.range(of: "\r\n") else { return nil }
        let parts = text[..<lineEnd.lowerBound].split(separator: " ", maxSplits: 2)
        guard parts.count >= 2, let code = Int(parts[1]), (100...599).contains(code) else { return nil }

        let (headers, body) = parseHTTPHeadersAndBody(text[lineEnd.upperBound...])
        let contentLen = (headers["Content-Length"] ?? headers["content-length"]).flatMap(Int.init)
        return HTTPResponseInfo(
            version: String(parts[0]),
            statusCode: code,
            reason: parts.count >= 3 ? String(parts[2]) : "",
            contentType: headers["Content-Type"] ?? headers["content-type"],
            contentLength: contentLen,
            headers: headers,
            bodyPreview: body
        )
    }

    private static func decodeHTTPText(_ data: Data) -> String? {
        String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1)
    }

    private static func parseHTTPHeadersAndBody(_ rest: Substring) -> ([String: String], String?) {
        let headerSection: Substring
        var bodyPreview: String?
        if let sep = rest.range(of: "\r\n\r\n") {
            headerSection = rest[..<sep.lowerBound]
            let rawBody = rest[sep.upperBound...]
            if !rawBody.isEmpty {
                bodyPreview = sanitizePreview(String(rawBody.prefix(2048)))
            }
        } else {
            headerSection = rest
        }

        var headers: [String: String] = [:]
        for line in headerSection.split(separator: "\r\n", omittingEmptySubsequences: true).prefix(64) {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces)
                let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if !key.isEmpty {
                    headers[key] = String(val.prefix(512))
                }
            }
        }
        return (headers, bodyPreview)
    }

    private static func sanitizePreview(_ text: String) -> String? {
        let scalars = text.unicodeScalars.filter { scalar in
            scalar.value == 9 || scalar.value == 10 || scalar.value == 13 || scalar.value >= 32
        }
        let cleaned = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }

    private static func u16BE(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }
}
