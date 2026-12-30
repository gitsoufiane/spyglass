import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

@main
struct SpyglassApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var store = InspectorStore()

    var body: some Scene {
        WindowGroup("Spyglass") {
            ContentView(store: store)
                .frame(minWidth: 980, minHeight: 600)
        }
        .defaultSize(width: 1220, height: 760)
    }
}
