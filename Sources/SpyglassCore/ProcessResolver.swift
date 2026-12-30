import CSpyglass
import Foundation

public struct ProcessDetails: Sendable, Equatable {
    public let path: String
    public let parentPid: Int32
    public let parentName: String

    public static let empty = ProcessDetails(path: "", parentPid: 0, parentName: "")
}

/// Caches PID -> executable path and parent process lineage via Darwin libproc.
/// Keyed by `(pid, processName)` with a short TTL so PID reuse never returns stale metadata.
public final class ProcessResolver: @unchecked Sendable {
    private struct CacheKey: Hashable {
        let pid: Int32
        let comm: String
    }

    private struct CacheEntry {
        let details: ProcessDetails
        let expiresAt: Double
    }

    private let lock = NSLock()
    private var cache: [CacheKey: CacheEntry] = [:]
    private let ttlSeconds: Double = 30.0
    private let maxEntries: Int = 4096

    public init() {}

    public func resolve(pid: Int32, processName: String, now: Double) -> ProcessDetails {
        guard pid > 0 else { return .empty }
        let key = CacheKey(pid: pid, comm: processName)

        lock.lock()
        if let cached = cache[key], cached.expiresAt > now {
            lock.unlock()
            return cached.details
        }
        lock.unlock()

        let path = readPath(pid: pid)
        let (ppid, parentName) = readParent(pid: pid)
        let details = ProcessDetails(path: path, parentPid: ppid, parentName: parentName)

        lock.lock()
        if cache.count >= maxEntries {
            cache.removeAll(keepingCapacity: true)
        }
        cache[key] = CacheEntry(details: details, expiresAt: now + ttlSeconds)
        lock.unlock()
        return details
    }

    public func resolvePath(pid: Int32, processName: String, now: Double) -> String {
        resolve(pid: pid, processName: processName, now: now).path
    }

    private func readPath(pid: Int32) -> String {
        var buffer = [CChar](repeating: 0, count: 4096)
        let written = spyglass_proc_path(pid, &buffer, UInt32(buffer.count))
        guard written > 0 else { return "" }
        let utf8 = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(bytes: utf8, encoding: .utf8) ?? ""
    }

    private func readParent(pid: Int32) -> (Int32, String) {
        var ppid: Int32 = 0
        var nameBuf = [CChar](repeating: 0, count: 128)
        guard spyglass_proc_parent(pid, &ppid, &nameBuf, nameBuf.count) else {
            return (0, "")
        }
        let utf8 = nameBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        let parentName = String(bytes: utf8, encoding: .utf8) ?? ""
        return (ppid, parentName)
    }
}
