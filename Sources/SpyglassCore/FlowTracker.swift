import Foundation

public struct PendingBatch: Sendable {
    public let flows: [FlowRecord]
    public let events: [RequestEvent]
    public let activeFlowCount: Int
    public let totalBytesCaptured: Int64
}

/// Aggregates parsed packets into bidirectional flows, correlates DNS answers to IPs,
/// and emits inspectable protocol events off the disk I/O path.
public final class FlowTracker: @unchecked Sendable {
    fileprivate struct MutableFlow {
        let flowKey: String
        let sessionId: String
        let firstSeen: Double
        var lastSeen: Double
        var direction: String
        let initialDirection: String
        let interfaceName: String
        let transportProtocol: String
        var appProtocol: String
        let pid: Int32
        var processName: String
        var processPath: String
        var effectivePid: Int32
        var effectiveProcess: String
        var parentPid: Int32
        var parentProcess: String
        let localIP: String
        let localPort: Int
        let remoteIP: String
        let remotePort: Int
        var domain: String
        var bytesIn: Int64
        var bytesOut: Int64
        var packetsIn: Int64
        var packetsOut: Int64
        var tlsVersion: String
        var tlsALPN: String
        var httpMethod: String
        var httpPath: String
        var httpStatus: Int
        var summary: String
        var dirty: Bool
    }

    private struct DNSCacheEntry {
        let domain: String
        let expiresAt: Double
    }

    private static let wellKnownPorts: [Int: String] = [
        22: "SSH", 53: "DNS", 80: "HTTP", 123: "NTP",
        443: "HTTPS/TLS", 465: "SMTPS", 587: "SMTP",
        853: "DoT", 993: "IMAPS", 5353: "mDNS", 8080: "HTTP", 8443: "HTTPS/TLS"
    ]

    private let sessionId: String
    private let processResolver: ProcessResolver
    private let lock = NSLock()
    private var flows: [String: MutableFlow] = [:]
    private var tupleToAppFlow: [String: String] = [:]
    private var pendingEvents: [RequestEvent] = []
    private var dnsCache: [String: DNSCacheEntry] = [:]
    private var totalBytesCaptured: Int64 = 0

    private let maxActiveFlows = 16_000
    private let maxPendingEvents = 32_000
    private let maxDNSCacheEntries = 8_192

    public init(sessionId: String = UUID().uuidString, processResolver: ProcessResolver = ProcessResolver()) {
        self.sessionId = sessionId
        self.processResolver = processResolver
    }

    public func ingest(_ packet: ParsedPacket) -> Bool {
        let localIP = packet.localIP
        let localPort = Int(packet.localPort)
        let remoteIP = packet.remoteIP
        let remotePort = Int(packet.remotePort)
        let protoName = packet.transport.name
        let procName = packet.processName.isEmpty ? "kernel" : packet.processName
        let effectiveName = packet.effectiveProcessName
        let tupleKey = "\(protoName)|\(packet.interfaceName)|\(localIP):\(localPort)|\(remoteIP):\(remotePort)"
        let defaultFlowKey = "\(sessionId)|\(packet.pid)|\(tupleKey)"
        let procDetails = processResolver.resolve(pid: packet.pid, processName: procName, now: packet.timestamp)

        lock.lock()
        defer { lock.unlock() }

        totalBytesCaptured += Int64(packet.wireLength)

        // Merge unattributed trailing kernel/kernel_task packets (FIN/ACK/RST) into the
        // owning app's active flow for the exact same 5-tuple so they never create duplicate rows.
        let flowKey: String
        if packet.pid <= 0, let ownerKey = tupleToAppFlow[tupleKey], flows[ownerKey] != nil {
            flowKey = ownerKey
        } else {
            flowKey = defaultFlowKey
            if packet.pid > 0 {
                tupleToAppFlow[tupleKey] = flowKey
            }
        }

        let isNewFlow = (flows[flowKey] == nil)
        var flow = flows[flowKey] ?? makeInitialFlow(
            flowKey: flowKey,
            packet: packet,
            procName: procName,
            procDetails: procDetails,
            effectiveName: effectiveName
        )

        updateCounters(flow: &flow, packet: packet)
        if flow.domain.isEmpty, let cached = lookupCachedDomainLocked(ip: remoteIP, now: packet.timestamp) {
            flow.domain = cached
        }

        var emittedProtocolEvent = false
        if !packet.payload.isEmpty {
            emittedProtocolEvent = inspectPayloadLocked(packet: packet, flow: &flow)
        }

        if isNewFlow && !emittedProtocolEvent {
            recordFlowStartEventLocked(flow: flow, packet: packet)
        }

        flow.dirty = true
        flows[flowKey] = flow
        if flows.count > maxActiveFlows {
            evictOldestFlowsLocked(now: packet.timestamp, idleCutoff: 30.0)
        }
        return pendingEvents.count >= 256
    }

    public func drainPendingBatch(now: Double = Date().timeIntervalSince1970, forceEvictAll: Bool = false) -> PendingBatch {
        lock.lock()
        defer { lock.unlock() }

        var dirtyFlows: [FlowRecord] = []
        dirtyFlows.reserveCapacity(min(flows.count, 512))

        for (key, value) in flows where value.dirty {
            dirtyFlows.append(makeRecord(from: value))
            flows[key]?.bytesIn = 0
            flows[key]?.bytesOut = 0
            flows[key]?.packetsIn = 0
            flows[key]?.packetsOut = 0
            flows[key]?.dirty = false
        }

        let events = pendingEvents
        pendingEvents.removeAll(keepingCapacity: true)

        if forceEvictAll {
            flows.removeAll(keepingCapacity: false)
            tupleToAppFlow.removeAll(keepingCapacity: false)
        } else {
            evictOldestFlowsLocked(now: now, idleCutoff: 60.0)
        }

        return PendingBatch(
            flows: dirtyFlows,
            events: events,
            activeFlowCount: flows.count,
            totalBytesCaptured: totalBytesCaptured
        )
    }

    public func cachedDomain(for ipAddress: String, now: Double = Date().timeIntervalSince1970) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return lookupCachedDomainLocked(ip: ipAddress, now: now)
    }
}

private extension FlowTracker {
    func makeInitialFlow(
        flowKey: String,
        packet: ParsedPacket,
        procName: String,
        procDetails: ProcessDetails,
        effectiveName: String
    ) -> MutableFlow {
        let initialDir = packet.direction == .inbound ? "in" : "out"
        let guessedApp = guessAppProtocol(transport: packet.transport, localPort: Int(packet.localPort), remotePort: Int(packet.remotePort))
        let defaultSummary = "\(guessedApp) \(packet.remoteIP):\(packet.remotePort)"

        return MutableFlow(
            flowKey: flowKey,
            sessionId: sessionId,
            firstSeen: packet.timestamp,
            lastSeen: packet.timestamp,
            direction: initialDir,
            initialDirection: initialDir,
            interfaceName: packet.interfaceName,
            transportProtocol: packet.transport.name,
            appProtocol: guessedApp,
            pid: packet.pid,
            processName: procName,
            processPath: procDetails.path,
            effectivePid: packet.effectivePid,
            effectiveProcess: effectiveName,
            parentPid: procDetails.parentPid,
            parentProcess: procDetails.parentName,
            localIP: packet.localIP,
            localPort: Int(packet.localPort),
            remoteIP: packet.remoteIP,
            remotePort: Int(packet.remotePort),
            domain: "",
            bytesIn: 0,
            bytesOut: 0,
            packetsIn: 0,
            packetsOut: 0,
            tlsVersion: "",
            tlsALPN: "",
            httpMethod: "",
            httpPath: "",
            httpStatus: 0,
            summary: defaultSummary,
            dirty: true
        )
    }

    func updateCounters(flow: inout MutableFlow, packet: ParsedPacket) {
        flow.lastSeen = max(flow.lastSeen, packet.timestamp)
        let bytes = Int64(packet.wireLength)
        if packet.direction == .inbound {
            flow.bytesIn += bytes
            flow.packetsIn += 1
            if flow.direction == "out" { flow.direction = "both" }
        } else {
            flow.bytesOut += bytes
            flow.packetsOut += 1
            if flow.direction == "in" { flow.direction = "both" }
        }
        if flow.effectiveProcess.isEmpty && !packet.effectiveProcessName.isEmpty {
            flow.effectiveProcess = packet.effectiveProcessName
            flow.effectivePid = packet.effectivePid
        }
    }

    func inspectPayloadLocked(packet: ParsedPacket, flow: inout MutableFlow) -> Bool {
        let isDNSPort = packet.srcPort == 53 || packet.dstPort == 53 || packet.srcPort == 5353 || packet.dstPort == 5353
        if isDNSPort, let dns = ProtocolInspectors.parseDNS(packet.payload, isTCP: packet.transport == .tcp) {
            handleDNSLocked(dns: dns, packet: packet, flow: &flow)
            return true
        }
        if packet.transport == .tcp {
            return inspectTCPPayloadLocked(packet: packet, flow: &flow)
        }
        if packet.transport == .udp, let quic = ProtocolInspectors.parseQUIC(packet.payload) {
            handleQUICLocked(quic: quic, packet: packet, flow: &flow)
            return true
        }
        return false
    }

    func inspectTCPPayloadLocked(packet: ParsedPacket, flow: inout MutableFlow) -> Bool {
        if let tls = ProtocolInspectors.parseTLSClientHello(packet.payload) {
            handleTLSLocked(tls: tls, packet: packet, flow: &flow)
            return true
        }
        if let req = ProtocolInspectors.parseHTTPRequest(packet.payload) {
            handleHTTPRequestLocked(req: req, packet: packet, flow: &flow)
            return true
        }
        if let res = ProtocolInspectors.parseHTTPResponse(packet.payload) {
            handleHTTPResponseLocked(res: res, packet: packet, flow: &flow)
            return true
        }
        return false
    }

    func handleDNSLocked(dns: DNSMessage, packet: ParsedPacket, flow: inout MutableFlow) {
        let isMDNS = packet.srcPort == 5353 || packet.dstPort == 5353
        flow.appProtocol = isMDNS ? "mDNS" : "DNS"
        if let firstQuestion = dns.questions.first?.name, !firstQuestion.isEmpty {
            flow.domain = firstQuestion
        }

        if dns.isResponse {
            let primaryName = dns.questions.first?.name
            for answer in dns.answers where answer.rtype == "A" || answer.rtype == "AAAA" {
                let targetDomain = primaryName ?? answer.name
                let ttl = max(60.0, min(Double(answer.ttl), 3600.0))
                cacheDomainLocked(ip: answer.value, domain: targetDomain, expiresAt: packet.timestamp + ttl)
            }
            let ansSummary = dns.answers.prefix(3).map { "\($0.rtype) \($0.value)" }.joined(separator: ", ")
            let qname = dns.questions.first?.name ?? dns.answers.first?.name ?? "?"
            flow.summary = ansSummary.isEmpty ? "DNS \(dns.rcode) \(qname)" : "DNS \(qname) → \(ansSummary)"
        } else if let question = dns.questions.first {
            flow.summary = "DNS \(question.qtype) \(question.name)"
        }

        appendEventLocked(
            flow: flow,
            packet: packet,
            kind: dns.isResponse ? "dns_response" : "dns_query",
            summary: flow.summary,
            detailsJSON: encodeJSON(dns)
        )
    }

    func handleTLSLocked(tls: TLSClientHelloInfo, packet: ParsedPacket, flow: inout MutableFlow) {
        flow.appProtocol = "HTTPS/TLS"
        flow.tlsVersion = tls.version
        flow.tlsALPN = tls.alpn.joined(separator: ",")
        if let sni = tls.sni, !sni.isEmpty {
            flow.domain = sni
        }
        let alpnPart = tls.alpn.isEmpty ? "" : " [\(tls.alpn.joined(separator: ","))]"
        let hostPart = tls.sni ?? flow.domain
        flow.summary = "\(tls.version)\(alpnPart) \(hostPart.isEmpty ? flow.remoteIP : hostPart)"

        appendEventLocked(
            flow: flow,
            packet: packet,
            kind: "tls_hello",
            summary: flow.summary,
            detailsJSON: encodeJSON(tls)
        )
    }

    func handleQUICLocked(quic: QUICInfo, packet: ParsedPacket, flow: inout MutableFlow) {
        flow.appProtocol = "QUIC"
        if let sni = quic.sni, !sni.isEmpty {
            flow.domain = sni
        }
        if !quic.alpn.isEmpty {
            flow.tlsALPN = quic.alpn.joined(separator: ",")
        }
        let alpnPart = quic.alpn.isEmpty ? "" : " [\(quic.alpn.joined(separator: ","))]"
        let hostPart = flow.domain.isEmpty ? flow.remoteIP : flow.domain
        flow.summary = "\(quic.version) \(quic.packetType)\(alpnPart) \(hostPart)"
        guard quic.packetType == "Initial" else { return }
        appendEventLocked(
            flow: flow,
            packet: packet,
            kind: "quic_initial",
            summary: flow.summary,
            detailsJSON: encodeJSON(quic)
        )
    }

    func handleHTTPRequestLocked(req: HTTPRequestInfo, packet: ParsedPacket, flow: inout MutableFlow) {
        flow.appProtocol = "HTTP"
        flow.httpMethod = req.method
        flow.httpPath = req.path
        if let host = req.host, !host.isEmpty {
            flow.domain = host.split(separator: ":").first.map(String.init) ?? host
        }
        flow.summary = "\(req.method) \(req.path)"
        appendEventLocked(
            flow: flow,
            packet: packet,
            kind: "http_request",
            summary: flow.summary,
            detailsJSON: encodeJSON(req)
        )
    }

    func handleHTTPResponseLocked(res: HTTPResponseInfo, packet: ParsedPacket, flow: inout MutableFlow) {
        flow.appProtocol = "HTTP"
        flow.httpStatus = res.statusCode
        let reqPart = flow.httpMethod.isEmpty ? "" : "\(flow.httpMethod) \(flow.httpPath) → "
        flow.summary = "\(reqPart)\(res.statusCode) \(res.reason)"
        appendEventLocked(
            flow: flow,
            packet: packet,
            kind: "http_response",
            summary: "\(res.statusCode) \(res.reason)",
            detailsJSON: encodeJSON(res)
        )
    }

    func recordFlowStartEventLocked(flow: MutableFlow, packet: ParsedPacket) {
        let details: [String: String] = [
            "transport": flow.transportProtocol,
            "interface": flow.interfaceName,
            "direction": flow.initialDirection,
            "tcp_flags": packet.tcpFlags.label,
            "process_path": flow.processPath
        ]
        appendEventLocked(
            flow: flow,
            packet: packet,
            kind: "flow_start",
            summary: flow.summary,
            detailsJSON: encodeJSON(details)
        )
    }

    func appendEventLocked(
        flow: MutableFlow,
        packet: ParsedPacket,
        kind: String,
        summary: String,
        detailsJSON: String
    ) {
        guard pendingEvents.count < maxPendingEvents else { return }
        pendingEvents.append(
            RequestEvent(
                id: 0,
                flowKey: flow.flowKey,
                timestamp: packet.timestamp,
                direction: packet.direction == .inbound ? "in" : "out",
                interfaceName: flow.interfaceName,
                pid: flow.pid,
                processName: flow.processName,
                effectiveProcess: flow.effectiveProcess,
                kind: kind,
                appProtocol: flow.appProtocol,
                localEndpoint: "\(flow.localIP):\(flow.localPort)",
                remoteEndpoint: "\(flow.remoteIP):\(flow.remotePort)",
                domain: flow.domain,
                summary: summary,
                detailsJSON: detailsJSON,
                byteLength: Int64(packet.wireLength)
            )
        )
    }

    func cacheDomainLocked(ip ipAddress: String, domain: String, expiresAt: Double) {
        if dnsCache.count >= maxDNSCacheEntries {
            dnsCache.removeAll(keepingCapacity: true)
        }
        dnsCache[ipAddress] = DNSCacheEntry(domain: domain, expiresAt: expiresAt)
    }

    func lookupCachedDomainLocked(ip ipAddress: String, now: Double) -> String? {
        guard let entry = dnsCache[ipAddress], entry.expiresAt > now else { return nil }
        return entry.domain
    }

    func evictOldestFlowsLocked(now: Double, idleCutoff: Double) {
        flows = flows.filter { _, value in
            value.dirty || (now - value.lastSeen) < idleCutoff
        }
        tupleToAppFlow = tupleToAppFlow.filter { _, targetKey in
            flows[targetKey] != nil
        }
    }

    func guessAppProtocol(transport: TransportProtocol, localPort: Int, remotePort: Int) -> String {
        if let known = Self.wellKnownPorts[remotePort] ?? Self.wellKnownPorts[localPort] {
            if known == "HTTPS/TLS" && transport == .udp { return "QUIC" }
            return known
        }
        return transport.name
    }

    func makeRecord(from flow: MutableFlow) -> FlowRecord {
        FlowRecord(
            id: 0,
            flowKey: flow.flowKey,
            sessionId: flow.sessionId,
            firstSeen: flow.firstSeen,
            lastSeen: flow.lastSeen,
            direction: flow.direction,
            initialDirection: flow.initialDirection,
            interfaceName: flow.interfaceName,
            transportProtocol: flow.transportProtocol,
            appProtocol: flow.appProtocol,
            pid: flow.pid,
            processName: flow.processName,
            processPath: flow.processPath,
            effectivePid: flow.effectivePid,
            effectiveProcess: flow.effectiveProcess,
            parentPid: flow.parentPid,
            parentProcess: flow.parentProcess,
            localIP: flow.localIP,
            localPort: flow.localPort,
            remoteIP: flow.remoteIP,
            remotePort: flow.remotePort,
            domain: flow.domain,
            bytesIn: flow.bytesIn,
            bytesOut: flow.bytesOut,
            packetsIn: flow.packetsIn,
            packetsOut: flow.packetsOut,
            tlsVersion: flow.tlsVersion,
            tlsALPN: flow.tlsALPN,
            httpMethod: flow.httpMethod,
            httpPath: flow.httpPath,
            httpStatus: flow.httpStatus,
            summary: flow.summary
        )
    }

    func encodeJSON<T: Encodable>(_ value: T) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(value), let text = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return text
    }
}
