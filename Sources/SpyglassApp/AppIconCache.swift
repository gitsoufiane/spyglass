import AppKit
import Foundation
import SwiftUI

@MainActor
final class AppIconCache {
    static let shared = AppIconCache()
    private var cache: [String: NSImage] = [:]

    func icon(forProcessPath path: String, processName: String) -> NSImage {
        let key = path.isEmpty ? "name:\(processName)" : path
        if let existing = cache[key] {
            return existing
        }

        let resolved: NSImage
        if let bundlePath = enclosingAppBundlePath(for: path),
           FileManager.default.fileExists(atPath: bundlePath) {
            resolved = NSWorkspace.shared.icon(forFile: bundlePath)
        } else if !path.isEmpty, FileManager.default.fileExists(atPath: path) {
            resolved = NSWorkspace.shared.icon(forFile: path)
        } else {
            let symbol = (processName == "kernel" || processName == "kernel_task") ? "cpu" : "terminal"
            resolved = NSImage(systemSymbolName: symbol, accessibilityDescription: processName)
                ?? NSWorkspace.shared.icon(forFile: "/bin/sh")
        }

        resolved.size = NSSize(width: 32, height: 32)
        if cache.count > 512 {
            cache.removeAll(keepingCapacity: true)
        }
        cache[key] = resolved
        return resolved
    }

    private func enclosingAppBundlePath(for executablePath: String) -> String? {
        guard let range = executablePath.range(of: ".app/") else {
            return executablePath.hasSuffix(".app") ? executablePath : nil
        }
        return String(executablePath[..<range.upperBound].dropLast())
    }
}

struct AppIconView: View {
    let processPath: String
    let processName: String
    var size: CGFloat = 16

    var body: some View {
        Image(nsImage: AppIconCache.shared.icon(forProcessPath: processPath, processName: processName))
            .resizable()
            .interpolation(.high)
            .frame(width: size, height: size)
    }
}
