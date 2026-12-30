import Foundation
import Security

public struct CodeSignatureInfo: Sendable, Codable, Equatable {
    public let path: String
    public let signed: Bool
    public let valid: Bool
    public let signingIdentifier: String
    public let teamIdentifier: String
    public let isAdHoc: Bool
    public let isApple: Bool

    public static func unsigned(path: String) -> CodeSignatureInfo {
        CodeSignatureInfo(
            path: path,
            signed: false,
            valid: false,
            signingIdentifier: "",
            teamIdentifier: "",
            isAdHoc: false,
            isApple: false
        )
    }
}

/// Inspects macOS code signatures via native Security.framework without spawning external tools.
public final class CodeSignatureInspector: @unchecked Sendable {
    private let lock = NSLock()
    private var cache: [String: CodeSignatureInfo] = [:]

    public init() {}

    public func inspect(path: String) -> CodeSignatureInfo {
        guard !path.isEmpty, FileManager.default.fileExists(atPath: path) else {
            return .unsigned(path: path)
        }

        lock.lock()
        if let cached = cache[path] {
            lock.unlock()
            return cached
        }
        lock.unlock()

        let result = evaluateSignature(path: path)
        lock.lock()
        if cache.count >= 1024 {
            cache.removeAll(keepingCapacity: true)
        }
        cache[path] = result
        lock.unlock()
        return result
    }

    private func evaluateSignature(path: String) -> CodeSignatureInfo {
        let url = URL(fileURLWithPath: path) as CFURL
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url, [], &staticCode) == errSecSuccess, let code = staticCode else {
            return .unsigned(path: path)
        }

        var rawInfo: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(code, infoFlags, &rawInfo) == errSecSuccess,
              let info = rawInfo as? [String: Any] else {
            return .unsigned(path: path)
        }

        let signingId = (info[kSecCodeInfoIdentifier as String] as? String) ?? ""
        let teamId = (info[kSecCodeInfoTeamIdentifier as String] as? String) ?? ""
        let flagsNum = (info[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        let isAdHoc = (flagsNum & 0x0002) != 0 // CS_ADHOC
        let hasCerts = !((info[kSecCodeInfoCertificates as String] as? [Any])?.isEmpty ?? true)
        let signed = !signingId.isEmpty || hasCerts

        let validityFlags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        let valid = signed && (SecStaticCodeCheckValidity(code, validityFlags, nil) == errSecSuccess)
        let isApple = teamId.isEmpty && !isAdHoc && valid && signingId.hasPrefix("com.apple.")

        return CodeSignatureInfo(
            path: path,
            signed: signed,
            valid: valid,
            signingIdentifier: signingId,
            teamIdentifier: teamId,
            isAdHoc: isAdHoc,
            isApple: isApple
        )
    }
}
