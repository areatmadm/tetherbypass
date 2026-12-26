import Foundation

struct ProxyStatsSnapshot: Equatable {
    var startedAt: Date?
    /// CONNECT sessions currently connecting or relaying.
    var tcpActive = 0
    var tcpTotal: UInt64 = 0
    var tcpFailed: UInt64 = 0
    /// Live UDP associations (one per client UDP ip:port).
    var udpAssociations = 0
    var udpAssociationsTotal: UInt64 = 0
    /// Live outbound UDP flows across all associations.
    var udpOutboundFlows = 0
    var udpDatagramsUp: UInt64 = 0
    var udpDatagramsDown: UInt64 = 0
    var udpDropped: UInt64 = 0
    /// New TCP connections refused because the descriptor budget was used up.
    var limitRejected: UInt64 = 0
    /// Idle or oldest UDP associations / outbound flows closed early to stay inside a limit.
    var limitEvicted: UInt64 = 0
    /// Payload bytes client → internet (TCP + UDP).
    var bytesUp: UInt64 = 0
    /// Payload bytes internet → client (TCP + UDP).
    var bytesDown: UInt64 = 0
}

/// Counters written from the proxy queue and read from the UI; guarded by a lock.
final class ProxyStats {
    private let lock = NSLock()
    private var value = ProxyStatsSnapshot()

    func update(_ body: (inout ProxyStatsSnapshot) -> Void) {
        lock.lock()
        body(&value)
        lock.unlock()
    }

    func snapshot() -> ProxyStatsSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

/// Small thread-safe rolling log.
final class ProxyLog {
    struct Entry: Identifiable, Equatable {
        let id: UInt64
        let date: Date
        let text: String
    }

    private let lock = NSLock()
    private let capacity: Int
    private var entries: [Entry] = []
    private var nextID: UInt64 = 1
    /// Optional mirror (used by the command-line test host). Set before the log is used.
    var echo: ((String) -> Void)?

    init(capacity: Int = 200) {
        self.capacity = max(capacity, 1)
    }

    func add(_ text: String) {
        lock.lock()
        entries.append(Entry(id: nextID, date: Date(), text: text))
        nextID += 1
        if entries.count > capacity {
            entries.removeFirst(entries.count - capacity)
        }
        lock.unlock()
        echo?(text)
    }

    /// ID of the newest entry (0 when empty); cheap change detection for the UI.
    var lastID: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return nextID - 1
    }

    func snapshot() -> [Entry] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }
}
