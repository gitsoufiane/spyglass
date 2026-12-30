import Foundation
import SpyglassCore
import SwiftUI

struct ContentView: View {
    @Bindable var store: InspectorStore
    @State private var showInspector = false
    @State private var showAgentSetup = false

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 200, ideal: 224, max: 260)
        } detail: {
            VStack(spacing: 0) {
                ActivityHeaderView(store: store)
                Divider()
                workspaceContent
            }
            .inspector(isPresented: $showInspector) {
                DetailInspectorView(store: store)
                    .inspectorColumnWidth(min: 320, ideal: 380, max: 520)
            }
        }
        .searchable(text: $store.searchText, prompt: "Search app, domain, IP, port, or URL")
        .onChange(of: store.searchText) { _, _ in Task { await store.refreshNow() } }
        .onChange(of: store.selectedFlowId) { _, newValue in
            store.loadEventsForSelectedFlow()
            if newValue != nil { showInspector = true }
        }
        .onChange(of: store.selectedEventId) { _, newValue in
            if newValue != nil { showInspector = true }
        }
        .onChange(of: store.mode) { _, newMode in
            if newMode == .apps || newMode == .domains {
                showInspector = false
            }
        }
        .toolbar { toolbarContent }
        .sheet(isPresented: $showAgentSetup) {
            AgentSetupSheet(store: store)
        }
        .task { store.startPolling() }
        .onDisappear { store.stopPolling() }
    }

    @ViewBuilder
    private var workspaceContent: some View {
        VStack(spacing: 0) {
            if let err = store.lastError {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    Text(err).font(.caption)
                    Spacer()
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 6)
                .background(Color.orange.opacity(0.12))
            }

            if store.flows.isEmpty && store.events.isEmpty && store.topApps.isEmpty && !store.hasActiveFilters {
                emptyStateView
            } else {
                switch store.mode {
                case .flows: FlowsTableView(store: store)
                case .events: EventsTableView(store: store)
                case .apps: AppsAnalyticsTableView(store: store)
                case .domains: DomainsAnalyticsTableView(store: store)
                }
            }

            if let msg = store.statusMessage {
                HStack {
                    Text(msg).font(.caption2).foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 4)
                .background(.bar)
            }
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List {
                Section("Views") {
                    ForEach(InspectorMode.allCases) { item in
                        HStack {
                            Label(item == .flows ? "Traffic" : item.rawValue, systemImage: item.symbol)
                            Spacer()
                            Text(badgeCount(for: item))
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                        .contentShape(Rectangle())
                        .fontWeight(store.mode == item ? .semibold : .regular)
                        .foregroundStyle(store.mode == item ? Color.accentColor : .primary)
                        .onTapGesture { store.mode = item }
                    }
                }

                Section("Direction") {
                    Picker("Direction", selection: Binding(
                        get: { store.selectedDirection ?? "all" },
                        set: { val in
                            store.selectedDirection = val == "all" ? nil : val
                            Task { await store.refreshNow() }
                        }
                    )) {
                        Text("All").tag("all")
                        Text("Out ↑").tag("out")
                        Text("In ↓").tag("in")
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                }
            }
            .listStyle(.sidebar)

            Divider()
            sidebarFooterCard
                .padding(12)
        }
    }

    private var sidebarFooterCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Circle()
                    .fill(store.captureStats?.isAlive == true ? Color.green : Color.secondary)
                    .frame(width: 8, height: 8)
                Text(store.captureStats?.isAlive == true ? "Recording" : "Recorder Idle")
                    .font(.caption.bold())
                Spacer()
                if let drops = store.captureStats?.packetsDroppedKernel {
                    Text("\(drops) drops")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(drops == 0 ? Color.secondary : Color.orange)
                }
            }

            if store.captureStats?.isAlive == true {
                Button(role: .destructive) {
                    store.stopRunningCapture()
                } label: {
                    Label("Stop Capture", systemImage: "stop.circle.fill")
                        .frame(maxWidth: .infinity)
                }
                .controlSize(.small)
            } else {
                Button {
                    store.startCaptureWithAdminPrompt()
                } label: {
                    Label("Start Capture…", systemImage: "record.circle")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }

            Divider()

            VStack(alignment: .leading, spacing: 5) {
                Text("AI Agent & Logs")
                    .font(.caption2.bold())
                    .foregroundStyle(.secondary)
                Text("~/.spyglass/")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                HStack(spacing: 6) {
                    Button("Open Logs") { store.openLogsFolder() }
                        .controlSize(.mini)
                    Button("Skill & Setup…") { showAgentSetup = true }
                        .controlSize(.mini)
                }
            }
        }
    }

    private var emptyStateView: some View {
        VStack(spacing: 14) {
            Image(systemName: "waveform.path.ecg")
                .font(.system(size: 38))
                .foregroundStyle(.secondary)
            Text("No Traffic Recorded Yet")
                .font(.title3.bold())
            Text("Passive macOS capture (`pktap,all`) records all incoming and outgoing traffic with zero slowdown.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 420)
            HStack(spacing: 10) {
                Button("Start Capture…") { store.startCaptureWithAdminPrompt() }
                    .buttonStyle(.borderedProminent)
                Button("Copy Terminal Command") { store.copyRecordCommand() }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding()
    }

    private func badgeCount(for mode: InspectorMode) -> String {
        switch mode {
        case .flows: return "\(store.totals.flows)"
        case .events: return "\(store.totals.events)"
        case .apps: return "\(store.topApps.count)"
        case .domains: return "\(store.topDomains.count)"
        }
    }

    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        ToolbarItemGroup(placement: .automatic) {
            Toggle(isOn: $store.autoRefresh) {
                Label("Live", systemImage: "dot.radiowaves.left.and.right")
            }
            .toggleStyle(.button)

            Button {
                Task { await store.refreshNow() }
            } label: {
                Label("Refresh", systemImage: "arrow.clockwise")
            }

            Menu {
                Button("Prune Older Than 1 Hour") { store.pruneOlderThan(hours: 1) }
                Button("Prune Older Than 24 Hours") { store.pruneOlderThan(hours: 24) }
                Divider()
                Button("Export Current View JSON…") { store.exportVisibleJSON() }
                Button("Copy Terminal Record Command") { store.copyRecordCommand() }
                Divider()
                Button("Clear All Traffic", role: .destructive) { store.clearDatabase() }
            } label: {
                Label("More", systemImage: "ellipsis.circle")
            }

            if store.mode == .flows || store.mode == .events {
                Button {
                    showInspector.toggle()
                } label: {
                    Label("Inspector", systemImage: "sidebar.right")
                }
            }
        }
    }
}
