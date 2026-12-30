import CommonCrypto
import CryptoKit
import Foundation

/// Passively extracts TLS ClientHello SNI and ALPN from QUIC v1 / v2 Initial packets
/// per RFC 9001 Section 5.2 and RFC 9369 Section 3.3.1 using only public Initial salts
/// and the packet's own Destination Connection ID.
public enum QUICParser {
    private static let v1Salt = Data([
        0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17,
        0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A
    ])

    private static let v2Salt = Data([
        0x0D, 0xED, 0xE3, 0xDE, 0xF7, 0x00, 0xA6, 0xDB, 0x81, 0x93,
        0x81, 0xBE, 0x6E, 0x26, 0x9D, 0xCB, 0xF9, 0xBD, 0x2E, 0xD9
    ])

    public static func inspect(_ data: Data) -> QUICInfo? {
        guard data.count >= 6 else { return nil }
        let bytes = Array(data)
        let firstByte = bytes[0]
        guard (firstByte & 0xC0) == 0xC0 else { return nil }

        let versionNum = (UInt32(bytes[1]) << 24)
            | (UInt32(bytes[2]) << 16)
            | (UInt32(bytes[3]) << 8)
            | UInt32(bytes[4])

        guard let versionName = decodeVersion(versionNum) else { return nil }
        let typeBits = Int((firstByte & 0x30) >> 4)
        let v1Types = ["Initial", "0-RTT", "Handshake", "Retry"]
        let v2Types = ["Retry", "Initial", "0-RTT", "Handshake"]
        let packetType = (versionNum == 0x6B3343CF ? v2Types : v1Types)[typeBits]

        var sni: String?
        var alpn: [String] = []
        if packetType == "Initial", versionNum == 0x00000001 || versionNum == 0x6B3343CF {
            if let hello = extractClientHello(bytes: bytes, isV2: versionNum == 0x6B3343CF) {
                sni = hello.sni
                alpn = hello.alpn
            }
        }
        return QUICInfo(version: versionName, packetType: packetType, sni: sni, alpn: alpn)
    }
}

private extension QUICParser {
    struct InitialHeader {
        let dcid: Data
        let pnOffset: Int
        let payloadLength: Int
    }

    struct InitialKeys {
        let key: SymmetricKey
        let ivBytes: [UInt8]
        let hpKey: [UInt8]
    }

    static func decodeVersion(_ versionNum: UInt32) -> String? {
        if versionNum == 0x00000001 { return "QUICv1" }
        if versionNum == 0x6B3343CF { return "QUICv2" }
        if (0xFF00001D...0xFF000022).contains(versionNum) { return "QUIC-draft-\(versionNum & 0xFF)" }
        return nil
    }

    static func extractClientHello(bytes: [UInt8], isV2: Bool) -> TLSClientHelloInfo? {
        guard let header = parseInitialHeader(bytes: bytes) else { return nil }
        let sampleStart = header.pnOffset + 4
        guard sampleStart + 16 <= bytes.count else { return nil }

        let keys = deriveClientInitialKeys(dcid: header.dcid, isV2: isV2)
        let sample = Array(bytes[sampleStart..<(sampleStart + 16)])
        guard let mask = aesECBBlock(key: keys.hpKey, input: sample), mask.count >= 5 else { return nil }

        let unmaskedFirst = bytes[0] ^ (mask[0] & 0x0F)
        let pnLen = Int(unmaskedFirst & 0x03) + 1
        guard header.pnOffset + pnLen + 16 <= bytes.count, header.payloadLength > pnLen + 16 else {
            return nil
        }

        var unmaskedHeader = Array(bytes[0..<(header.pnOffset + pnLen)])
        unmaskedHeader[0] = unmaskedFirst
        var packetNumber: UInt64 = 0
        for idx in 0..<pnLen {
            let pnByte = bytes[header.pnOffset + idx] ^ mask[1 + idx]
            unmaskedHeader[header.pnOffset + idx] = pnByte
            packetNumber = (packetNumber << 8) | UInt64(pnByte)
        }

        let ciphertextStart = header.pnOffset + pnLen
        let packetEnd = min(bytes.count, header.pnOffset + header.payloadLength)
        guard packetEnd - ciphertextStart > 16 else { return nil }

        let ciphertext = Data(bytes[ciphertextStart..<(packetEnd - 16)])
        let tag = Data(bytes[(packetEnd - 16)..<packetEnd])
        guard let plaintext = decryptGCM(
            keys: keys,
            packetNumber: packetNumber,
            aad: Data(unmaskedHeader),
            ciphertext: ciphertext,
            tag: tag
        ) else {
            return nil
        }

        guard let cryptoPayload = extractCryptoPayload(plaintext) else { return nil }
        return parseHandshakeClientHello(cryptoPayload)
    }

    static func parseInitialHeader(bytes: [UInt8]) -> InitialHeader? {
        guard bytes.count >= 7 else { return nil }
        let dcidLen = Int(bytes[5])
        guard dcidLen > 0, dcidLen <= 20, 6 + dcidLen < bytes.count else { return nil }
        let dcid = Data(bytes[6..<(6 + dcidLen)])

        var pos = 6 + dcidLen
        let scidLen = Int(bytes[pos])
        pos += 1 + scidLen
        guard pos < bytes.count else { return nil }

        guard let (tokenLen, afterTokenLen) = readVarInt(bytes, offset: pos) else { return nil }
        pos = afterTokenLen + Int(tokenLen)
        guard pos < bytes.count else { return nil }

        guard let (payloadLen, pnOffset) = readVarInt(bytes, offset: pos), payloadLen > 16 else {
            return nil
        }
        return InitialHeader(dcid: dcid, pnOffset: pnOffset, payloadLength: Int(payloadLen))
    }

    static func deriveClientInitialKeys(dcid: Data, isV2: Bool) -> InitialKeys {
        let salt = isV2 ? v2Salt : v1Salt
        let initialSecret = HMAC<SHA256>.authenticationCode(for: dcid, using: SymmetricKey(data: salt))
        let clientSecret = hkdfExpandLabel(secret: Data(initialSecret), label: "client in", length: 32)
        let keyLabel = isV2 ? "quicv2 key" : "quic key"
        let ivLabel = isV2 ? "quicv2 iv" : "quic iv"
        let hpLabel = isV2 ? "quicv2 hp" : "quic hp"
        let keyData = hkdfExpandLabel(secret: clientSecret, label: keyLabel, length: 16)
        let ivData = hkdfExpandLabel(secret: clientSecret, label: ivLabel, length: 12)
        let hpData = hkdfExpandLabel(secret: clientSecret, label: hpLabel, length: 16)
        return InitialKeys(
            key: SymmetricKey(data: keyData),
            ivBytes: Array(ivData),
            hpKey: Array(hpData)
        )
    }

    static func hkdfExpandLabel(secret: Data, label: String, length: Int) -> Data {
        let fullLabel = Data(("tls13 " + label).utf8)
        var info = Data()
        info.append(UInt8((length >> 8) & 0xFF))
        info.append(UInt8(length & 0xFF))
        info.append(UInt8(fullLabel.count))
        info.append(fullLabel)
        info.append(0) // empty context

        // Output length is <= 32 bytes (single SHA-256 HMAC block).
        var blockInput = info
        blockInput.append(1)
        let mac = HMAC<SHA256>.authenticationCode(for: blockInput, using: SymmetricKey(data: secret))
        return Data(mac.prefix(length))
    }

    static func aesECBBlock(key: [UInt8], input: [UInt8]) -> [UInt8]? {
        guard key.count == 16, input.count == 16 else { return nil }
        var output = [UInt8](repeating: 0, count: 16)
        var outLen: size_t = 0
        let status = CCCrypt(
            CCOperation(kCCEncrypt),
            CCAlgorithm(kCCAlgorithmAES128),
            CCOptions(kCCOptionECBMode),
            key,
            key.count,
            nil,
            input,
            input.count,
            &output,
            output.count,
            &outLen
        )
        return status == kCCSuccess ? output : nil
    }

    static func decryptGCM(
        keys: InitialKeys,
        packetNumber: UInt64,
        aad: Data,
        ciphertext: Data,
        tag: Data
    ) -> [UInt8]? {
        var nonceBytes = keys.ivBytes
        for shift in 0..<8 {
            let byteVal = UInt8((packetNumber >> UInt64(shift * 8)) & 0xFF)
            nonceBytes[nonceBytes.count - 1 - shift] ^= byteVal
        }
        guard let nonce = try? AES.GCM.Nonce(data: nonceBytes),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag),
              let plain = try? AES.GCM.open(box, using: keys.key, authenticating: aad) else {
            return nil
        }
        return Array(plain)
    }

    static func extractCryptoPayload(_ plaintext: [UInt8]) -> Data? {
        var pos = 0
        var chunks: [(offset: UInt64, data: [UInt8])] = []
        while pos < plaintext.count {
            let frameType = plaintext[pos]
            pos += 1
            if frameType == 0x00 || frameType == 0x01 { // PADDING or PING
                continue
            }
            if frameType == 0x06 { // CRYPTO
                guard let (offset, afterOff) = readVarInt(plaintext, offset: pos),
                      let (len, afterLen) = readVarInt(plaintext, offset: afterOff),
                      afterLen + Int(len) <= plaintext.count else {
                    break
                }
                let slice = Array(plaintext[afterLen..<(afterLen + Int(len))])
                chunks.append((offset: offset, data: slice))
                pos = afterLen + Int(len)
            } else {
                break
            }
        }
        guard !chunks.isEmpty else { return nil }
        chunks.sort { $0.offset < $1.offset }
        guard chunks[0].offset == 0 else { return nil }
        var combined = Data()
        for chunk in chunks {
            combined.append(contentsOf: chunk.data)
        }
        return combined
    }

    static func parseHandshakeClientHello(_ handshake: Data) -> TLSClientHelloInfo? {
        guard handshake.count >= 40, handshake[handshake.startIndex] == 0x01 else { return nil }
        var record = Data([0x16, 0x03, 0x03, UInt8((handshake.count >> 8) & 0xFF), UInt8(handshake.count & 0xFF)])
        record.append(handshake)
        return ProtocolInspectors.parseTLSClientHello(record)
    }

    static func readVarInt(_ bytes: [UInt8], offset: Int) -> (UInt64, Int)? {
        guard offset < bytes.count else { return nil }
        let prefix = bytes[offset] >> 6
        let length = 1 << Int(prefix)
        guard offset + length <= bytes.count else { return nil }
        var value = UInt64(bytes[offset] & 0x3F)
        for idx in 1..<length {
            value = (value << 8) | UInt64(bytes[offset + idx])
        }
        return (value, offset + length)
    }
}
