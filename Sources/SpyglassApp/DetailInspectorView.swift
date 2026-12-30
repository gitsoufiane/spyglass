import Foundation
import SpyglassCore
import SwiftUI

struct DetailInspectorView: View {
    let store: InspectorStore

    var body: some View {
        Group {
            if store.mode == .flows, let flow = store.selectedFlow {
                flowDetail(flow)
            } else if store.mode == .events, let event = store.selectedEvent {
                eventDetail(event)
            } else {
                ContentUnavailableView(
                    "Select a Flow or Event",
                    systemImage: "waveform.path.ecg",
                    description: Text("Inspect process lineage, binary path, DNS answers, TLS SNI/ALPN, QUIC metadata, and HTTP requests.")
                )
            }
        }
        .frame(minWidth: 330, idealWidth: 400)
    }

    private func flowDetail(_ flow: FlowRecord) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                flowHeader(flow)
                quickActionsRow(flow)
                trafficRatioBar(bytesIn: flow.bytesIn, bytesOut: flow.bytesOut)
                processBox(flow)
                connectionBox(flow)
                eventsBox(flow)
            }
            .padding()
        }
    }

    private func flowHeader(_ flow: FlowRecord) -> some View {
        HStack(spacing: 10) {
            AppIconView(processPath: flow.processPath, processName: flow.processName, size: 32)
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text(flow.displayApp).font(.headline).lineLimit(1)
                    Spacer()
                    ProtocolPill(label: flow.appProtocol)
                }
                Text(flow.displayHost)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
    }

    private func quickActionsRow(_ flow: FlowRecord) -> some View {
        HStack(spacing: 8) {
            Button("Only App") { store.drillIntoApp(flow.processName) }
                .controlSize(.small)
            if !flow.domain.isEmpty {
                Button("Only Domain") { store.drillIntoDomain(flow.domain) }
                    .controlSize(.small)
            }
            Button("Copy CLI") { store.copyInspectCommand(for: flow) }
                .controlSize(.small)
            Spacer()
        }
    }

    private func trafficRatioBar(bytesIn: Int64, bytesOut: Int64) -> some View {
        let total = max(1, bytesIn + bytesOut)
        let inFrac = CGFloat(bytesIn) / CGFloat(total)
        return VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("↓ \(ByteFormatting.format(bytesIn))")
                    .font(.caption.monospacedDigit().bold()).foregroundStyle(.blue)
                Spacer()
                Text("↑ \(ByteFormatting.format(bytesOut))")
                    .font(.caption.monospacedDigit().bold()).foregroundStyle(.green)
            }
            GeometryReader { geo in
                HStack(spacing: 1) {
                    Rectangle().fill(Color.blue.opacity(0.75))
                        .frame(width: max(0, geo.size.width * inFrac))
                    Rectangle().fill(Color.green.opacity(0.75))
                }
                .clipShape(Capsule())
            }
            .frame(height: 6)
        }
    }

    private func processBox(_ flow: FlowRecord) -> some View {
        GroupBox("Process & Lineage") {
            VStack(alignment: .leading, spacing: 6) {
                kvRow("Process", "\(flow.processName) (PID \(flow.pid))")
                if !flow.effectiveProcess.isEmpty && flow.effectiveProcess != flow.processName {
                    kvRow("Effective App", "\(flow.effectiveProcess) (ePID \(flow.effectivePid))")
                }
                if !flow.parentProcess.isEmpty && flow.parentPid > 0 {
                    kvRow("Spawned By", "\(flow.parentProcess) (PPID \(flow.parentPid))")
                }
                if !flow.processPath.isEmpty {
                    HStack(alignment: .top) {
                        Text("Binary").font(.caption).foregroundStyle(.secondary).frame(width: 92, alignment: .leading)
                        Text(flow.processPath)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                        Spacer(minLength: 4)
                        Button {
                            store.revealBinary(at: flow.processPath)
                        } label: {
                            Image(systemName: "folder")
                        }
                        .buttonStyle(.borderless)
                        .help("Reveal binary in Finder")
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func connectionBox(_ flow: FlowRecord) -> some View {
        GroupBox("Connection") {
            VStack(alignment: .leading, spacing: 6) {
                kvRow("Direction", "\(flow.directionSymbol) \(flow.direction) (initiated: \(flow.initialDirection))")
                kvRow("Interface", flow.interfaceName)
                kvRow("Protocol", "\(flow.appProtocol) over \(flow.transportProtocol)")
                kvRow("Local", "\(flow.localIP):\(flow.localPort)")
                kvRow("Remote", "\(flow.remoteIP):\(flow.remotePort)")
                if !flow.domain.isEmpty { kvRow("Domain", flow.domain) }
                kvRow("Packets", "↓ \(flow.packetsIn)  ↑ \(flow.packetsOut)")
                kvRow("Duration", String(format: "%.2fs", flow.durationSeconds))
                if !flow.tlsVersion.isEmpty { kvRow("TLS", "\(flow.tlsVersion) \(flow.tlsALPN)") }
                if !flow.httpMethod.isEmpty { kvRow("HTTP", "\(flow.httpMethod) \(flow.httpPath) (\(flow.httpStatus))") }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func eventsBox(_ flow: FlowRecord) -> some View {
        GroupBox("Protocol Events (\(store.selectedFlowEvents.count))") {
            if store.selectedFlowEvents.isEmpty {
                Text("No L7 protocol events recorded for this flow.")
                    .foregroundStyle(.secondary)
                    .font(.caption)
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(store.selectedFlowEvents) { event in
                        StructuredEventCard(event: event, store: store)
                        if event.id != store.selectedFlowEvents.last?.id {
                            Divider()
                        }
                    }
                }
            }
        }
    }

    private func eventDetail(_ event: RequestEvent) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text(event.displayApp).font(.headline)
                    Spacer()
                    ProtocolPill(label: event.kind)
                }
                GroupBox("Metadata") {
                    VStack(alignment: .leading, spacing: 6) {
                        kvRow("Time", formatDetailTime(event.timestamp))
                        kvRow("Direction", event.direction == "in" ? "↓ Incoming" : "↑ Outgoing")
                        kvRow("Interface", event.interfaceName)
                        kvRow("PID", "\(event.pid)")
                        kvRow("Local", event.localEndpoint)
                        kvRow("Remote", event.remoteEndpoint)
                        if !event.domain.isEmpty { kvRow("Domain", event.domain) }
                        kvRow("Size", ByteFormatting.format(event.byteLength))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                GroupBox("Decoded Payload") {
                    StructuredEventCard(event: event, store: store)
                }
            }
            .padding()
        }
    }

    private func kvRow(_ key: String, _ value: String) -> some View {
        HStack(alignment: .top) {
            Text(key).font(.caption).foregroundStyle(.secondary).frame(width: 92, alignment: .leading)
            Text(value).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            Spacer(minLength: 0)
        }
    }
}

private struct StructuredEventCard: View {
    let event: RequestEvent
    let store: InspectorStore
    @State private var showRawJSON = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                ProtocolPill(label: event.kind)
                Text(event.direction == "in" ? "↓" : "↑").font(.caption.monospaced())
                Text(formatDetailTime(event.timestamp)).font(.caption.monospaced()).foregroundStyle(.secondary)
                Spacer()
                Button {
                    store.copyText(prettyJSON(event.detailsJSON), label: "event JSON")
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless)
                .help("Copy JSON")
            }

            decodedBody

            if event.detailsJSON != "{}" {
                DisclosureGroup("Raw JSON", isExpanded: $showRawJSON) {
                    Text(prettyJSON(event.detailsJSON))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .padding(6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.primary.opacity(0.04))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var decodedBody: some View {
        switch event.kind {
        case "http_request":
            if let req: HTTPRequestInfo = decode(event.detailsJSON) {
                httpRequestView(req)
            } else {
                Text(event.summary).font(.caption).textSelection(.enabled)
            }
        case "http_response":
            if let res: HTTPResponseInfo = decode(event.detailsJSON) {
                httpResponseView(res)
            } else {
                Text(event.summary).font(.caption).textSelection(.enabled)
            }
        case "dns_query", "dns_response":
            if let dns: DNSMessage = decode(event.detailsJSON) {
                dnsView(dns)
            } else {
                Text(event.summary).font(.caption).textSelection(.enabled)
            }
        case "tls_hello":
            if let tls: TLSClientHelloInfo = decode(event.detailsJSON) {
                tlsView(tls)
            } else {
                Text(event.summary).font(.caption).textSelection(.enabled)
            }
        case "quic_initial":
            if let quic: QUICInfo = decode(event.detailsJSON) {
                quicView(quic)
            } else {
                Text(event.summary).font(.caption).textSelection(.enabled)
            }
        default:
            Text(event.summary).font(.caption).textSelection(.enabled)
        }
    }

    private func httpRequestView(_ req: HTTPRequestInfo) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("\(req.method) \(req.path)")
                    .font(.system(.caption, design: .monospaced).bold())
                    .textSelection(.enabled)
                Spacer()
                Button("Copy cURL") {
                    store.copyText(buildCurlCommand(req), label: "cURL command")
                }
                .controlSize(.mini)
            }
            headersList(req.headers)
            if let body = req.bodyPreview {
                bodyBlock(body)
            }
        }
    }

    private func httpResponseView(_ res: HTTPResponseInfo) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("\(res.version) \(res.statusCode) \(res.reason)")
                .font(.system(.caption, design: .monospaced).bold())
                .foregroundStyle(res.statusCode < 400 ? .green : .orange)
            headersList(res.headers)
            if let body = res.bodyPreview {
                bodyBlock(body)
            }
        }
    }

    private func dnsView(_ dns: DNSMessage) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(Array(dns.questions.enumerated()), id: \.offset) { _, question in
                Text("Q: \(question.qtype) \(question.name)")
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
            }
            if dns.isResponse {
                Text("Status: \(dns.rcode) (\(dns.answers.count) answers)")
                    .font(.caption2).foregroundStyle(.secondary)
                ForEach(Array(dns.answers.enumerated()), id: \.offset) { _, ans in
                    HStack {
                        Text(ans.rtype).font(.caption2.monospaced().bold()).frame(width: 44, alignment: .leading)
                        Text(ans.value).font(.caption2.monospaced()).textSelection(.enabled)
                        Spacer()
                        Text("\(ans.ttl)s").font(.caption2.monospaced()).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func tlsView(_ tls: TLSClientHelloInfo) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            if let sni = tls.sni {
                Text("SNI: \(sni)").font(.system(.caption, design: .monospaced).bold()).textSelection(.enabled)
            }
            Text("\(tls.version) · \(tls.cipherSuiteCount) cipher suites\(tls.alpn.isEmpty ? "" : " · ALPN: \(tls.alpn.joined(separator: ", "))")")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private func quicView(_ quic: QUICInfo) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            if let sni = quic.sni {
                Text("SNI: \(sni)").font(.system(.caption, design: .monospaced).bold()).textSelection(.enabled)
            }
            Text("\(quic.version) \(quic.packetType)\(quic.alpn.isEmpty ? "" : " · ALPN: \(quic.alpn.joined(separator: ", "))")")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private func headersList(_ headers: [String: String]) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            ForEach(headers.keys.sorted().prefix(12), id: \.self) { key in
                HStack(alignment: .top, spacing: 6) {
                    Text("\(key):").font(.system(size: 10, weight: .semibold, design: .monospaced)).foregroundStyle(.secondary)
                    Text(headers[key] ?? "").font(.system(size: 10, design: .monospaced)).textSelection(.enabled)
                }
            }
        }
    }

    private func bodyBlock(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 10, design: .monospaced))
            .textSelection(.enabled)
            .padding(6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.primary.opacity(0.04))
            .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private func buildCurlCommand(_ req: HTTPRequestInfo) -> String {
        let host = req.host ?? event.remoteEndpoint
        var parts = ["curl -X \(req.method) 'http://\(host)\(req.path)'"]
        for key in req.headers.keys.sorted() where key.lowercased() != "host" {
            if let val = req.headers[key] {
                let escaped = val.replacingOccurrences(of: "'", with: "'\\''")
                parts.append("-H '\(key): \(escaped)'")
            }
        }
        return parts.joined(separator: " ")
    }

    private func decode<T: Decodable>(_ raw: String) -> T? {
        guard let data = raw.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(T.self, from: data)
    }
}

private func formatDetailTime(_ timestamp: Double) -> String {
    let formatter = DateFormatter()
    formatter.dateFormat = "HH:mm:ss.SSS"
    return formatter.string(from: Date(timeIntervalSince1970: timestamp))
}

private func prettyJSON(_ raw: String) -> String {
    guard let data = raw.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data),
          let pretty = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
          let text = String(bytes: pretty, encoding: .utf8) else {
        return raw
    }
    return text
}
