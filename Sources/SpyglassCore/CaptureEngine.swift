import CSpyglass
import Foundation

public struct CaptureConfig: Sendable {
    public let interfaceSpec: String
    public let databasePath: String
    public let pcapngPath: String?
    public let bpfFilter: String?
    public let snaplen: Int32
    public let bufferBytes: Int32
    public let timeoutMs: Int32
    public let flushIntervalMs: UInt64

    public init(
        interfaceSpec: String = "pktap,all",
        databasePath: String = SpyglassPaths.defaultDatabasePath(),
        pcapngPath: String? = nil,
        bpfFilter: String? = nil,
        snaplen: Int32 = 65535,
        bufferBytes: Int32 = 16 * 1024 * 1024,
        timeoutMs: Int32 = 100,
        flushIntervalMs: UInt64 = 400
    ) {
        self.interfaceSpec = interfaceSpec
        self.databasePath = databasePath
        self.pcapngPath = pcapngPath
        self.bpfFilter = bpfFilter
        self.snaplen = snaplen
        self.bufferBytes = bufferBytes
        self.timeoutMs = timeoutMs
        self.flushIntervalMs = flushIntervalMs
    }
}

public enum CaptureEngineError: Error, LocalizedError {
    case openFailed(String)

    public var errorDescription: String? {
        switch self {
        case .openFailed(let message): return message
        }
    }
}

/// Passive non-blocking packet recorder.
/// Capture runs on a dedicated BPF reader loop while SQLite WAL persistence runs on a separate
/// batched writer thread, so disk I/O never stalls BPF reads and capture never touches live traffic.
public final class CaptureEngine: @unchecked Sendable {
    public let config: CaptureConfig
    public let sessionId: String
    public let store: SQLiteStore

    private let tracker: FlowTracker
    private let logExporter: AgentLogExporter
    private let stateLock = NSLock()
    private var handle: OpaquePointer?
    private var datalink: UInt32 = PktapParser.dltPktapDarwin
    private var running = false
    private var startedAt: Double = 0
    private var lastSummaryWrite: Double = 0
    private var processedPackets: Int64 = 0
    private let flushSignal = DispatchSemaphore(value: 0)
    private let writerDone = DispatchSemaphore(value: 0)

    public init(config: CaptureConfig = CaptureConfig()) throws {
        self.config = config
        self.sessionId = UUID().uuidString
        self.store = try SQLiteStore(path: config.databasePath, readOnly: false)
        self.tracker = FlowTracker(sessionId: sessionId)
        self.logExporter = AgentLogExporter(databasePath: config.databasePath)
    }

    public func start(onPacket: (@Sendable (ParsedPacket) -> Void)? = nil) throws {
        let wantPktap = config.interfaceSpec.hasPrefix("pktap")
            || config.interfaceSpec == "all"
            || config.interfaceSpec == "any"

        var errbuf = [CChar](repeating: 0, count: 512)
        let opened: OpaquePointer? = config.interfaceSpec.withCString { devPtr in
            withOptionalCString(config.bpfFilter) { filterPtr in
                withOptionalCString(config.pcapngPath) { pcapPtr in
                    spyglass_open(
                        devPtr,
                        config.snaplen,
                        config.bufferBytes,
                        config.timeoutMs,
                        wantPktap,
                        filterPtr,
                        pcapPtr,
                        &errbuf,
                        errbuf.count
                    )
                }
            }
        }

        guard let activeHandle = opened else {
            let utf8 = errbuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
            let message = String(bytes: utf8, encoding: .utf8) ?? "failed to open capture handle"
            throw CaptureEngineError.openFailed(message)
        }

        let dlt = UInt32(max(0, spyglass_datalink(activeHandle)))
        stateLock.lock()
        self.handle = activeHandle
        self.datalink = dlt
        self.running = true
        self.startedAt = Date().timeIntervalSince1970
        stateLock.unlock()

        startWriterThread()
        runCaptureLoop(handle: activeHandle, dlt: dlt, onPacket: onPacket)
        finishShutdown(handle: activeHandle)
    }

    public func stop() {
        stateLock.lock()
        running = false
        let currentHandle = handle
        stateLock.unlock()
        if let activeHandle = currentHandle {
            spyglass_breakloop(activeHandle)
        }
        flushSignal.signal()
    }

    public func currentStats(isRunning: Bool) -> CaptureStats {
        stateLock.lock()
        let activeHandle = handle
        let start = startedAt
        let localPackets = processedPackets
        stateLock.unlock()

        var stats = spyglass_stats_t(packets_received: 0, packets_dropped_kernel: 0, packets_dropped_interface: 0)
        var recv = localPackets
        var dropKernel: Int64 = 0
        var dropIface: Int64 = 0
        if let activeHandle, spyglass_get_stats(activeHandle, &stats) == 0 {
            recv = max(localPackets, Int64(stats.packets_received))
            dropKernel = Int64(stats.packets_dropped_kernel)
            dropIface = Int64(stats.packets_dropped_interface)
        }

        return CaptureStats(
            sessionId: sessionId,
            startedAt: start,
            updatedAt: Date().timeIntervalSince1970,
            recorderPid: getpid(),
            packetsReceived: recv,
            packetsDroppedKernel: dropKernel,
            packetsDroppedInterface: dropIface,
            bytesCaptured: 0,
            activeFlows: 0,
            interfaceSpec: config.interfaceSpec,
            isRunning: isRunning
        )
    }
}

private extension CaptureEngine {
    final class CallbackContext {
        let engine: CaptureEngine
        let dlt: UInt32
        let onPacket: (@Sendable (ParsedPacket) -> Void)?

        init(engine: CaptureEngine, dlt: UInt32, onPacket: (@Sendable (ParsedPacket) -> Void)?) {
            self.engine = engine
            self.dlt = dlt
            self.onPacket = onPacket
        }
    }

    func runCaptureLoop(
        handle activeHandle: OpaquePointer,
        dlt: UInt32,
        onPacket: (@Sendable (ParsedPacket) -> Void)?
    ) {
        let context = CallbackContext(engine: self, dlt: dlt, onPacket: onPacket)
        let contextPtr = Unmanaged.passRetained(context).toOpaque()
        defer { Unmanaged<CallbackContext>.fromOpaque(contextPtr).release() }

        let callback: spyglass_packet_callback = { rawCtx, tvSec, tvUsec, caplen, wirelen, bytesPtr in
            guard let rawCtx, let bytesPtr, caplen > 0 else { return }
            let ctx = Unmanaged<CallbackContext>.fromOpaque(rawCtx).takeUnretainedValue()
            let timestamp = Double(tvSec) + (Double(tvUsec) / 1_000_000.0)
            let buffer = UnsafeBufferPointer(start: bytesPtr, count: Int(caplen))
            ctx.engine.handleRawPacket(
                buffer: buffer,
                dlt: ctx.dlt,
                timestamp: timestamp,
                wireLength: Int(wirelen),
                onPacket: ctx.onPacket
            )
        }

        while isRunning() {
            let result = spyglass_dispatch(activeHandle, 256, callback, contextPtr)
            if result == -2 || result < 0 {
                break
            }
        }
    }

    func handleRawPacket(
        buffer: UnsafeBufferPointer<UInt8>,
        dlt: UInt32,
        timestamp: Double,
        wireLength: Int,
        onPacket: (@Sendable (ParsedPacket) -> Void)?
    ) {
        stateLock.lock()
        processedPackets += 1
        stateLock.unlock()

        guard let parsed = PktapParser.parse(
            bytes: buffer,
            dlt: dlt,
            timestamp: timestamp,
            wireLength: wireLength,
            fallbackInterface: config.interfaceSpec
        ) else {
            return
        }

        let shouldFlush = tracker.ingest(parsed)
        if shouldFlush {
            flushSignal.signal()
        }
        onPacket?(parsed)
    }

    func startWriterThread() {
        let queue = DispatchQueue(label: "spyglass.sqlite.writer", qos: .utility)
        queue.async { [weak self] in
            guard let self else { return }
            let timeout = DispatchTimeInterval.milliseconds(Int(self.config.flushIntervalMs))
            while self.isRunning() {
                _ = self.flushSignal.wait(timeout: .now() + timeout)
                self.flushBatch(isRunning: self.isRunning(), forceEvictAll: false)
            }
            self.flushBatch(isRunning: false, forceEvictAll: true)
            self.writerDone.signal()
        }
    }

    func flushBatch(isRunning: Bool, forceEvictAll: Bool) {
        let batch = tracker.drainPendingBatch(forceEvictAll: forceEvictAll)
        let baseStats = currentStats(isRunning: isRunning)
        let stats = CaptureStats(
            sessionId: baseStats.sessionId,
            startedAt: baseStats.startedAt,
            updatedAt: baseStats.updatedAt,
            recorderPid: baseStats.recorderPid,
            packetsReceived: baseStats.packetsReceived,
            packetsDroppedKernel: baseStats.packetsDroppedKernel,
            packetsDroppedInterface: baseStats.packetsDroppedInterface,
            bytesCaptured: batch.totalBytesCaptured,
            activeFlows: Int64(batch.activeFlowCount),
            interfaceSpec: baseStats.interfaceSpec,
            isRunning: isRunning
        )
        do {
            try store.persist(flows: batch.flows, events: batch.events, stats: stats)
            if !batch.events.isEmpty {
                logExporter.appendEvents(batch.events)
            }
            let now = Date().timeIntervalSince1970
            if !isRunning || (now - lastSummaryWrite) >= 5.0 {
                lastSummaryWrite = now
                logExporter.writeSummary(from: store)
            }
        } catch {
            fputs("spyglass writer warning: \(error.localizedDescription)\n", stderr)
        }
    }

    func finishShutdown(handle activeHandle: OpaquePointer) {
        stateLock.lock()
        running = false
        stateLock.unlock()

        flushSignal.signal()
        _ = writerDone.wait(timeout: .now() + .seconds(5))

        stateLock.lock()
        self.handle = nil
        stateLock.unlock()
        spyglass_close(activeHandle)
    }

    func isRunning() -> Bool {
        stateLock.lock()
        let active = running
        stateLock.unlock()
        return active
    }

    func withOptionalCString<Result>(_ string: String?, body: (UnsafePointer<CChar>?) -> Result) -> Result {
        if let unwrapped = string, !unwrapped.isEmpty {
            return unwrapped.withCString { body($0) }
        }
        return body(nil)
    }
}
