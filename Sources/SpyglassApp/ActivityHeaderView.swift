import Charts
import Foundation
import SpyglassCore
import SwiftUI

struct ActivityHeaderView: View {
    @Bindable var store: InspectorStore

    private let protocols = ["HTTPS/TLS", "HTTP", "DNS", "mDNS", "QUIC", "SSH", "TCP", "UDP", "ICMP"]

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                statsStrip
                miniSparkline
                Spacer(minLength: 8)
                inlineControls
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)

            if store.hasActiveFilters {
                Divider()
                activeFilterChipsBar
            }
        }
        .background(.bar)
    }

    private var statsStrip: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text("↓ \(formatRate(store.bytesInPerSec))")
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.blue)
                    Text("↑ \(formatRate(store.bytesOutPerSec))")
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.green)
                }
                Text("Total ↓ \(ByteFormatting.format(store.totals.bytesIn)) · ↑ \(ByteFormatting.format(store.totals.bytesOut)) · \(ByteFormatting.format(store.dbFileSizeBytes))")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var miniSparkline: some View {
        Group {
            if !store.timeline.isEmpty {
                Chart(store.timeline) { bucket in
                    let timeDate = Date(timeIntervalSince1970: bucket.timestamp)
                    BarMark(
                        x: .value("Time", timeDate),
                        y: .value("In", Double(bucket.bytesIn) / 1024.0)
                    )
                    .foregroundStyle(Color.blue.opacity(0.6))
                    BarMark(
                        x: .value("Time", timeDate),
                        y: .value("Out", Double(bucket.bytesOut) / 1024.0)
                    )
                    .foregroundStyle(Color.green.opacity(0.7))
                }
                .chartXAxis(.hidden)
                .chartYAxis(.hidden)
                .chartLegend(.hidden)
                .frame(width: 130, height: 28)
            }
        }
    }

    private var inlineControls: some View {
        HStack(spacing: 8) {
            Picker("Window", selection: $store.timeRange) {
                Text("5m").tag(TimeRangeOption.fiveMin)
                Text("1h").tag(TimeRangeOption.oneHour)
                Text("All").tag(TimeRangeOption.all)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 128)
            .onChange(of: store.timeRange) { _, _ in Task { await store.refreshNow() } }

            if store.mode == .flows || store.mode == .events {
                Picker("Protocol", selection: Binding(
                    get: { store.selectedProtocol ?? "__all__" },
                    set: { val in
                        store.selectedProtocol = val == "__all__" ? nil : val
                        Task { await store.refreshNow() }
                    }
                )) {
                    Text("All Protocols").tag("__all__")
                    ForEach(protocols, id: \.self) { proto in
                        Text(proto).tag(proto)
                    }
                }
                .labelsHidden()
                .frame(width: 112)

                Picker("Interface", selection: Binding(
                    get: { store.selectedInterface ?? "__all__" },
                    set: { val in
                        store.selectedInterface = val == "__all__" ? nil : val
                        Task { await store.refreshNow() }
                    }
                )) {
                    Text("All Ifaces").tag("__all__")
                    ForEach(store.availableInterfaces, id: \.self) { iface in
                        Text(iface).tag(iface)
                    }
                }
                .labelsHidden()
                .frame(width: 94)
            }

            if store.mode == .flows {
                Picker("Sort", selection: $store.sortBy) {
                    ForEach(FlowSortOrder.allCases, id: \.self) { sort in
                        Text(sort.label).tag(sort)
                    }
                }
                .labelsHidden()
                .frame(width: 102)
                .onChange(of: store.sortBy) { _, _ in Task { await store.refreshNow() } }
            }

            Toggle("Apps only", isOn: $store.hideKernel)
                .toggleStyle(.checkbox)
                .controlSize(.small)
                .help("Hide unattributed kernel packets")
                .onChange(of: store.hideKernel) { _, _ in Task { await store.refreshNow() } }
        }
    }

    private var activeFilterChipsBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                if let app = store.selectedApp {
                    chip("App: \(app)") {
                        store.selectedApp = nil
                        Task { await store.refreshNow() }
                    }
                }
                if let domain = store.selectedDomain {
                    chip("Domain: \(domain)") {
                        store.selectedDomain = nil
                        Task { await store.refreshNow() }
                    }
                }
                if let dir = store.selectedDirection {
                    chip(dir == "in" ? "Incoming ↓" : "Outgoing ↑") {
                        store.selectedDirection = nil
                        Task { await store.refreshNow() }
                    }
                }
                if let proto = store.selectedProtocol {
                    chip(proto) {
                        store.selectedProtocol = nil
                        Task { await store.refreshNow() }
                    }
                }
                if let iface = store.selectedInterface {
                    chip(iface) {
                        store.selectedInterface = nil
                        Task { await store.refreshNow() }
                    }
                }
                if let kind = store.selectedEventKind {
                    chip(kind) {
                        store.selectedEventKind = nil
                        Task { await store.refreshNow() }
                    }
                }
                if store.timeRange != .all {
                    chip("Last \(store.timeRange.rawValue)") {
                        store.timeRange = .all
                        Task { await store.refreshNow() }
                    }
                }
                Button("Reset") { store.clearFilters() }
                    .buttonStyle(.link)
                    .font(.caption2)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 5)
        }
    }

    private func chip(_ label: String, onRemove: @escaping () -> Void) -> some View {
        HStack(spacing: 4) {
            Text(label).font(.caption2.weight(.medium))
            Button(action: onRemove) {
                Image(systemName: "xmark.circle.fill").font(.caption2)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 2)
        .background(Color.accentColor.opacity(0.14))
        .foregroundStyle(Color.accentColor)
        .clipShape(Capsule())
    }

    private func formatRate(_ bytesPerSec: Double) -> String {
        if bytesPerSec < 1024 {
            return String(format: "%.0f B/s", bytesPerSec)
        }
        let kilobytes = bytesPerSec / 1024.0
        if kilobytes < 1024 {
            return String(format: "%.1f KB/s", kilobytes)
        }
        return String(format: "%.2f MB/s", kilobytes / 1024.0)
    }
}
