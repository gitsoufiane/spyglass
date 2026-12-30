import Foundation
import SpyglassCore
import SwiftUI

struct ProtocolPill: View {
    let label: String

    var body: some View {
        Text(label)
            .font(.system(size: 10, weight: .semibold, design: .monospaced))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(pillColor.opacity(0.14))
            .foregroundStyle(pillColor)
            .clipShape(Capsule())
    }

    private var pillColor: Color {
        switch label {
        case "HTTPS/TLS", "tls_hello": return .green
        case "HTTP", "http_request", "http_response": return .blue
        case "DNS", "mDNS", "dns_query", "dns_response": return .purple
        case "QUIC", "quic_initial": return .orange
        case "SSH": return .teal
        default: return .secondary
        }
    }
}

struct FlowsTableView: View {
    @Bindable var store: InspectorStore

    var body: some View {
        Table(store.flows, selection: $store.selectedFlowId) {
            TableColumn("App") { flow in
                HStack(spacing: 7) {
                    Text(flow.directionSymbol)
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundStyle(flow.initialDirection == "in" ? .blue : .green)
                        .frame(width: 22, alignment: .center)
                    AppIconView(processPath: flow.processPath, processName: flow.processName, size: 16)
                    Text(flow.displayApp)
                        .font(.system(size: 12, weight: .medium))
                        .lineLimit(1)
                }
            }
            .width(min: 150, ideal: 195, max: 280)

            TableColumn("Destination") { flow in
                HStack(spacing: 5) {
                    Text(flow.displayHost)
                        .font(.system(size: 11, design: .monospaced))
                        .lineLimit(1)
                    if flow.interfaceName == "lo0" {
                        Text("lo0")
                            .font(.system(size: 9, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .width(min: 170, ideal: 250)

            TableColumn("Protocol") { flow in
                ProtocolPill(label: flow.appProtocol)
            }
            .width(min: 72, ideal: 84, max: 100)

            TableColumn("Traffic") { flow in
                HStack(spacing: 8) {
                    Text("↓\(ByteFormatting.format(flow.bytesIn))")
                        .foregroundStyle(flow.bytesIn > 0 ? .blue : .secondary)
                    Text("↑\(ByteFormatting.format(flow.bytesOut))")
                        .foregroundStyle(flow.bytesOut > 0 ? .green : .secondary)
                }
                .font(.system(size: 11, design: .monospaced))
            }
            .width(min: 126, ideal: 148, max: 180)

            TableColumn("Details") { flow in
                Text(flow.summary)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .width(min: 150, ideal: 240)

            TableColumn("Time") { flow in
                Text(formatShortTime(flow.lastSeen))
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .width(min: 62, ideal: 68, max: 78)
        }
        .contextMenu(forSelectionType: FlowRecord.ID.self) { ids in
            if let firstId = ids.first, let flow = store.flows.first(where: { $0.id == firstId }) {
                Button("Filter by App: \(flow.processName)") {
                    store.drillIntoApp(flow.processName)
                }
                if !flow.domain.isEmpty {
                    Button("Filter by Domain: \(flow.domain)") {
                        store.drillIntoDomain(flow.domain)
                    }
                    Button("Copy Domain") {
                        store.copyText(flow.domain, label: "domain")
                    }
                }
                Button("Copy Endpoint") {
                    store.copyText("\(flow.remoteIP):\(flow.remotePort)", label: "endpoint")
                }
                Button("Copy `spyglass inspect \(flow.id)`") {
                    store.copyInspectCommand(for: flow)
                }
                if !flow.processPath.isEmpty {
                    Divider()
                    Button("Reveal Binary in Finder") {
                        store.revealBinary(at: flow.processPath)
                    }
                }
            }
        }
    }
}

struct EventsTableView: View {
    @Bindable var store: InspectorStore

    private let eventKinds: [(label: String, value: String?)] = [
        ("All", nil),
        ("TLS", "tls_hello"),
        ("DNS Query", "dns_query"),
        ("DNS Answer", "dns_response"),
        ("HTTP Req", "http_request"),
        ("HTTP Res", "http_response"),
        ("QUIC", "quic_initial"),
        ("Flow Start", "flow_start")
    ]

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                ForEach(eventKinds, id: \.label) { item in
                    let active = store.selectedEventKind == item.value
                    Button(item.label) {
                        store.selectedEventKind = item.value
                        Task { await store.refreshNow() }
                    }
                    .buttonStyle(.bordered)
                    .tint(active ? .accentColor : .secondary)
                    .controlSize(.small)
                }
                Spacer()
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 6)
            Divider()

            Table(store.events, selection: $store.selectedEventId) {
                TableColumn("App") { event in
                    HStack(spacing: 6) {
                        Text(event.direction == "in" ? "↓" : "↑")
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                            .foregroundStyle(event.direction == "in" ? .blue : .green)
                            .frame(width: 14)
                        Text(event.displayApp)
                            .font(.system(size: 12, weight: .medium))
                            .lineLimit(1)
                    }
                }
                .width(min: 130, ideal: 170, max: 240)

                TableColumn("Event") { event in
                    ProtocolPill(label: event.kind)
                }
                .width(min: 80, ideal: 95, max: 115)

                TableColumn("Destination") { event in
                    Text(event.domain.isEmpty ? event.remoteEndpoint : event.domain)
                        .font(.system(size: 11, design: .monospaced))
                        .lineLimit(1)
                }
                .width(min: 150, ideal: 220)

                TableColumn("Summary") { event in
                    Text(event.summary)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .width(min: 180, ideal: 280)

                TableColumn("Time") { event in
                    Text(formatShortTime(event.timestamp))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                .width(min: 62, ideal: 68, max: 78)
            }
        }
    }
}

struct AppsAnalyticsTableView: View {
    @Bindable var store: InspectorStore

    var body: some View {
        Table(store.filteredApps) {
            TableColumn("Application") { app in
                HStack(spacing: 8) {
                    AppIconView(processPath: app.processPath, processName: app.processName, size: 18)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(app.processName)
                            .font(.system(size: 12, weight: .medium))
                            .lineLimit(1)
                        if !app.processPath.isEmpty {
                            Text(app.processPath)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.tertiary)
                                .lineLimit(1)
                        }
                    }
                }
                .contentShape(Rectangle())
                .onTapGesture { store.drillIntoApp(app.processName) }
            }
            .width(min: 220, ideal: 310)

            TableColumn("PIDs") { app in
                HStack(spacing: 4) {
                    Text("\(app.distinctPids)")
                        .font(.system(size: 11, weight: app.distinctPids >= 5 ? .bold : .regular, design: .monospaced))
                        .foregroundStyle(app.distinctPids >= 5 ? .orange : .secondary)
                    if app.distinctPids >= 5 {
                        Text("churn")
                            .font(.system(size: 9, weight: .bold))
                            .padding(.horizontal, 4)
                            .padding(.vertical, 1)
                            .background(Color.orange.opacity(0.18))
                            .foregroundStyle(.orange)
                            .clipShape(Capsule())
                    }
                }
            }
            .width(min: 68, ideal: 86, max: 104)

            TableColumn("Domains") { app in
                Text("\(app.uniqueDomains)").font(.system(size: 11, design: .monospaced))
            }
            .width(min: 55, ideal: 68, max: 82)

            TableColumn("Flows") { app in
                Text("\(app.flowCount)").font(.system(size: 11, design: .monospaced))
            }
            .width(min: 54, ideal: 68, max: 82)

            TableColumn("Traffic") { app in
                HStack(spacing: 8) {
                    Text("↓\(ByteFormatting.format(app.bytesIn))").foregroundStyle(.blue)
                    Text("↑\(ByteFormatting.format(app.bytesOut))").foregroundStyle(.green)
                }
                .font(.system(size: 11, design: .monospaced))
            }
            .width(min: 135, ideal: 160, max: 200)

            TableColumn("") { app in
                Button("View Flows") { store.drillIntoApp(app.processName) }
                    .buttonStyle(.link)
                    .controlSize(.small)
            }
            .width(min: 76, ideal: 84, max: 96)
        }
    }
}

struct DomainsAnalyticsTableView: View {
    @Bindable var store: InspectorStore

    var body: some View {
        Table(store.filteredDomains) {
            TableColumn("Domain") { item in
                Text(item.domain)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .lineLimit(1)
                    .contentShape(Rectangle())
                    .onTapGesture { store.drillIntoDomain(item.domain) }
            }
            .width(min: 220, ideal: 310)

            TableColumn("Top App") { item in
                Text(item.topApp.isEmpty ? "—" : item.topApp)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .width(min: 110, ideal: 150)

            TableColumn("Apps") { item in
                Text("\(item.appCount)").font(.system(size: 11, design: .monospaced))
            }
            .width(min: 44, ideal: 56, max: 70)

            TableColumn("Flows") { item in
                Text("\(item.flowCount)").font(.system(size: 11, design: .monospaced))
            }
            .width(min: 54, ideal: 68, max: 82)

            TableColumn("Traffic") { item in
                HStack(spacing: 8) {
                    Text("↓\(ByteFormatting.format(item.bytesIn))").foregroundStyle(.blue)
                    Text("↑\(ByteFormatting.format(item.bytesOut))").foregroundStyle(.green)
                }
                .font(.system(size: 11, design: .monospaced))
            }
            .width(min: 135, ideal: 160, max: 200)

            TableColumn("") { item in
                Button("View Flows") { store.drillIntoDomain(item.domain) }
                    .buttonStyle(.link)
                    .controlSize(.small)
            }
            .width(min: 76, ideal: 84, max: 96)
        }
    }
}

private func formatShortTime(_ timestamp: Double) -> String {
    let formatter = DateFormatter()
    formatter.dateFormat = "HH:mm:ss"
    return formatter.string(from: Date(timeIntervalSince1970: timestamp))
}
