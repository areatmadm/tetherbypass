import Foundation
import Network

/// One UDP association = one inbound UDP flow on the relay listener (one client ip:port).
/// Datagrams from the client carry a SOCKS5 UDP header naming the destination; each distinct
/// destination gets its own outbound UDP NWConnection, and replies are wrapped with the same
/// header on the way back. Confined to the server queue.
final class UDPAssociation {
    /// Outbound flows per association; the least recently used one is evicted beyond this.
    static let maxOutboundFlows = 256
    /// Datagrams held while an outbound flow is still being set up (DNS, path).
    static let maxPending = 32
    /// A DNS query's own flow is dropped this long after the query if no answer came.
    static let oneShotTimeout: TimeInterval = 10
    /// Datagrams handed to an outbound flow but not yet taken by the stack.
    static let maxInFlight = 512
    /// Replies handed to the client-side flow but not yet taken by the stack.
    static let maxDownInFlight = 1024

    /// Map key of an outbound flow: the destination, plus a serial that is 0 for the regular
    /// (shared, long-lived) flow and unique for one-shot DNS flows.
    private struct Slot: Hashable {
        let destination: SocksAddress
        let serial: UInt64
    }

    private final class Outbound {
        let slot: Slot
        var key: SocksAddress { slot.destination }
        var isOneShot: Bool { slot.serial != 0 }
        var connection: NWConnection?
        var triedNAT64 = false
        /// RSV RSV FRAG ATYP ADDR PORT, prepended to every reply from this destination.
        let header: Data
        var ready = false
        var pending: [Data] = []
        var inFlight = 0
        var lastUsed: UInt64

        init(slot: Slot, now: UInt64) {
            self.slot = slot
            self.header = Data([0, 0, 0] + slot.destination.encoded)
            self.lastUsed = now
        }
    }

    let id: UInt64
    let controlID: UInt64
    private let flow: NWConnection
    private weak var server: Socks5Server?
    private let queue: DispatchQueue
    private let idleLimit: UInt64
    private var outbound: [Slot: Outbound] = [:]
    private var nextSerial: UInt64 = 1
    private(set) var lastActivity = DispatchTime.now().uptimeNanoseconds
    private var started = false
    private var closed = false
    private var downInFlight = 0

    init(id: UInt64, flow: NWConnection, controlID: UInt64, server: Socks5Server) {
        self.id = id
        self.flow = flow
        self.controlID = controlID
        self.server = server
        self.queue = server.queue
        self.idleLimit = UInt64(server.udpIdleTimeout * 1_000_000_000)
    }

    func start() {
        server?.stats.update {
            $0.udpAssociations += 1
            $0.udpAssociationsTotal += 1
        }
        flow.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                if !self.started {
                    self.started = true
                    self.receiveFromClient()
                }
            case .failed(let error):
                self.server?.logThrottled("udp-flow", "UDP 클라이언트 흐름 실패: \(Socks5Server.describe(error))")
                self.close()
            case .cancelled:
                self.close()
            default:
                break
            }
        }
        flow.start(queue: queue)
    }

    func close() {
        guard !closed else { return }
        closed = true
        let flows = outbound.count
        for entry in outbound.values {
            entry.connection?.stateUpdateHandler = nil
            entry.connection?.cancel()
        }
        outbound.removeAll()
        flow.stateUpdateHandler = nil
        flow.cancel()
        server?.stats.update {
            $0.udpAssociations -= 1
            $0.udpOutboundFlows -= flows
        }
        server?.associationDidClose(self)
    }

    /// Evicts idle outbound flows; returns true when the whole association has been idle too long.
    func sweep(now: UInt64) -> Bool {
        let limit = idleLimit
        let oneShotLimit = min(limit, UInt64(Self.oneShotTimeout * 1_000_000_000))
        for entry in Array(outbound.values) where now > entry.lastUsed
            && now - entry.lastUsed > (entry.isOneShot ? oneShotLimit : limit) {
            remove(entry)
        }
        return now > lastActivity && now - lastActivity > limit
    }

    // MARK: - Client → remote

    private func receiveFromClient() {
        flow.receiveMessage { [weak self] data, _, _, error in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                self.handleClientDatagram(data)
            }
            if let error {
                self.server?.logThrottled("udp-flow", "UDP 클라이언트 수신 오류: \(Socks5Server.describe(error))")
                self.close()
                return
            }
            self.receiveFromClient()
        }
    }

    private func handleClientDatagram(_ datagram: Data) {
        // RSV(2) | FRAG(1) | ATYP | DST.ADDR | DST.PORT | DATA
        let head = [UInt8](datagram.prefix(3 + SocksAddress.maxEncodedLength))
        guard head.count >= 4, head[2] == 0x00,
              case .ok(let destination, let length) = SocksAddress.parse(head, at: 3),
              destination.port != 0 else {
            drop()   // truncated header, fragment (FRAG != 0) or unsupported ATYP
            return
        }
        let headerLength = 3 + length
        guard datagram.count > headerLength else {
            drop()
            return
        }
        let payload = datagram.subdata(in: (datagram.startIndex + headerLength)..<datagram.endIndex)
        let now = DispatchTime.now().uptimeNanoseconds
        lastActivity = now
        // DNS gets a flow (and so a source port) per query, like a resolver would use: carrier
        // NAT64/CGN gear tends to close a port-53 mapping after the first answer, which loses
        // the other answers when several queries share one flow (measured on cellular: 6
        // queries on one flow, 1–3 answers; separate flows, all answered).
        let slot = Slot(destination: destination, serial: destination.port == 53 ? takeSerial() : 0)
        guard let entry = outbound[slot] ?? makeOutbound(slot, now: now) else {
            drop()
            return
        }
        entry.lastUsed = now
        if entry.ready {
            send(payload, via: entry)
        } else if entry.pending.count < Self.maxPending {
            entry.pending.append(payload)
        } else {
            drop()
        }
    }

    private func takeSerial() -> UInt64 {
        defer { nextSerial += 1 }
        return nextSerial
    }

    private func makeOutbound(_ slot: Slot, now: UInt64) -> Outbound? {
        let destination = slot.destination
        guard let server, let port = NWEndpoint.Port(rawValue: destination.port) else { return nil }
        if outbound.count >= Self.maxOutboundFlows {
            // Evict the least recently used flow; pending DNS one-shots go before real flows.
            let oneShots = outbound.values.filter { $0.isOneShot }
            let candidates = oneShots.isEmpty ? Array(outbound.values) : oneShots
            if let oldest = candidates.min(by: { $0.lastUsed < $1.lastUsed }) {
                remove(oldest)
                server.noteFlowEvicted(id, flows: Self.maxOutboundFlows)
            }
        }
        let entry = Outbound(slot: slot, now: now)
        outbound[slot] = entry
        server.stats.update { $0.udpOutboundFlows += 1 }
        if case .ipv4(let ipv4) = destination.host, server.prefersNAT64 {
            // The outbound interface is IPv6-only: go through NAT64 straight away. Datagrams
            // wait in `pending` until the prefix is known.
            entry.triedNAT64 = true
            server.nat64Host(for: ipv4) { [weak self, weak entry] host in
                guard let self, let entry, !self.closed, self.outbound[entry.slot] === entry else { return }
                self.connect(entry, to: host ?? destination.nwHost, port: port)
            }
        } else {
            connect(entry, to: destination.nwHost, port: port)
        }
        return entry
    }

    private func connect(_ entry: Outbound, to host: NWEndpoint.Host, port: NWEndpoint.Port) {
        guard let server else { return }
        entry.connection?.stateUpdateHandler = nil
        entry.connection?.cancel()
        entry.ready = false
        let connection = NWConnection(host: host, port: port, using: server.outboundUDPParameters())
        entry.connection = connection
        connection.stateUpdateHandler = { [weak self, weak entry, weak connection] state in
            guard let self, let entry, let connection, !self.closed,
                  self.outbound[entry.slot] === entry, entry.connection === connection else { return }
            switch state {
            case .ready:
                guard !entry.ready else { return }
                entry.ready = true
                let queued = entry.pending
                entry.pending.removeAll()
                for payload in queued {
                    self.send(payload, via: entry)
                }
                self.receiveFromRemote(entry, connection)
            case .failed(let error):
                self.server?.logThrottled("udp-remote", "UDP 원격 실패 \(entry.key): \(Socks5Server.describe(error))")
                self.remove(entry)
            case .waiting(let error):
                // No IPv4 route on the outbound interface: retry once through NAT64. Otherwise
                // just wait; queued datagrams stay bounded by maxPending.
                guard !entry.triedNAT64, error.isNoRoute, case .ipv4(let ipv4) = entry.key.host,
                      let server = self.server else { return }
                entry.triedNAT64 = true
                server.nat64Host(for: ipv4) { [weak self, weak entry] host in
                    guard let self, let entry, let host, !self.closed,
                          self.outbound[entry.slot] === entry else { return }
                    self.connect(entry, to: host, port: port)
                }
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    private func send(_ payload: Data, via entry: Outbound) {
        guard let connection = entry.connection, entry.inFlight < Self.maxInFlight else {
            drop()
            return
        }
        entry.inFlight += 1
        let count = UInt64(payload.count)
        connection.send(content: payload, completion: .contentProcessed { [weak self, weak entry] error in
            entry?.inFlight -= 1
            guard let self, !self.closed, error == nil else { return }
            self.server?.stats.update {
                $0.bytesUp += count
                $0.udpDatagramsUp += 1
            }
        })
    }

    // MARK: - Remote → client

    /// A read is always outstanding on every outbound flow: Network.framework's datagram
    /// flows hold very little while nobody is reading, so waiting for the client-side send
    /// before reading again loses replies that arrive close together (seen on a real phone:
    /// 6 DNS answers on one flow, 1–2 delivered). Memory stays bounded by `maxDownInFlight`.
    private func receiveFromRemote(_ entry: Outbound, _ connection: NWConnection) {
        connection.receiveMessage { [weak self, weak entry, weak connection] data, _, _, error in
            guard let self, let entry, let connection, !self.closed,
                  self.outbound[entry.slot] === entry, entry.connection === connection else { return }
            if let data, !data.isEmpty {
                self.forwardToClient(data, from: entry)
                if entry.isOneShot {
                    self.remove(entry)   // one query, one answer
                    return
                }
            }
            if let error {
                // e.g. ICMP port unreachable; the next datagram for this destination reconnects
                self.server?.logThrottled("udp-remote", "UDP 원격 오류 \(entry.key): \(Socks5Server.describe(error))")
                self.remove(entry)
            } else {
                self.receiveFromRemote(entry, connection)
            }
        }
    }

    private func forwardToClient(_ data: Data, from entry: Outbound) {
        let now = DispatchTime.now().uptimeNanoseconds
        entry.lastUsed = now
        lastActivity = now
        guard downInFlight < Self.maxDownInFlight else {
            drop()   // the client side is not draining
            return
        }
        var packet = entry.header
        packet.append(data)
        let count = UInt64(data.count)
        downInFlight += 1
        flow.send(content: packet, completion: .contentProcessed { [weak self] sendError in
            guard let self else { return }
            self.downInFlight -= 1
            guard !self.closed else { return }
            if let sendError {
                // the client's UDP socket is gone
                self.server?.logThrottled("udp-client", "UDP 클라이언트 전송 오류: \(Socks5Server.describe(sendError))")
                self.close()
                return
            }
            self.server?.stats.update {
                $0.bytesDown += count
                $0.udpDatagramsDown += 1
            }
        })
    }

    private func remove(_ entry: Outbound) {
        guard outbound[entry.slot] === entry else { return }
        outbound[entry.slot] = nil
        entry.connection?.stateUpdateHandler = nil
        entry.connection?.cancel()
        server?.stats.update { $0.udpOutboundFlows -= 1 }
    }

    private func drop() {
        server?.stats.update { $0.udpDropped += 1 }
    }
}
