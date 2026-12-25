import Foundation
import Network

/// One accepted SOCKS5 TCP connection: negotiation, then either a CONNECT relay or the control
/// channel of a UDP association. Confined to the server queue.
final class TCPSession {
    static let handshakeTimeout: TimeInterval = 15
    static let connectTimeout: TimeInterval = 10
    /// How long an outbound connection may sit in `.waiting` (no route, interface down…)
    /// before the CONNECT is failed.
    static let waitingGrace: TimeInterval = 3
    /// After one direction has finished (FIN), the other may stay silent this long.
    static let halfClosedIdle: TimeInterval = 120
    static let chunkSize = 128 * 1024

    private enum Phase {
        case greeting, request, connecting, relaying, udpControl, failing, closed
    }

    private enum Direction {
        case up, down
    }

    let id: UInt64
    private let client: NWConnection
    private weak var server: Socks5Server?
    private let queue: DispatchQueue

    private var phase: Phase = .greeting
    private var started = false
    private var inbox: [UInt8] = []
    private var isHTTP = false
    private var originRequest: Data?
    private var remote: NWConnection?
    private var target: SocksAddress?
    private var deadline: DispatchWorkItem?
    private var graceTimer: DispatchWorkItem?
    private var lastWaitingError: NWError?
    private var triedNAT64 = false
    private var upDone = false
    private var downDone = false
    private var lastActivity = DispatchTime.now().uptimeNanoseconds
    private var watchdogArmed = false
    private var countedActive = false

    // UDP ASSOCIATE control state (read by the server when matching inbound UDP flows).
    private(set) var clientIP: [UInt8] = []
    private(set) var declaredUDPPort: UInt16 = 0
    var boundFlows = Set<UInt64>()

    init(id: UInt64, client: NWConnection, server: Socks5Server) {
        self.id = id
        self.client = client
        self.server = server
        self.queue = server.queue
    }

    func start() {
        client.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                if !self.started {
                    self.started = true
                    self.readHandshake()
                }
            case .failed, .cancelled:
                self.close()
            default:
                break
            }
        }
        armDeadline(Self.handshakeTimeout) { $0.close() }
        client.start(queue: queue)
    }

    func close() {
        guard phase != .closed else { return }
        phase = .closed
        deadline?.cancel()
        deadline = nil
        graceTimer?.cancel()
        graceTimer = nil
        client.stateUpdateHandler = nil
        client.cancel()
        remote?.stateUpdateHandler = nil
        remote?.cancel()
        remote = nil
        if countedActive {
            countedActive = false
            server?.stats.update { $0.tcpActive -= 1 }
        }
        server?.sessionDidClose(self)
    }

    // MARK: - Negotiation

    private func readHandshake() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 1024) { [weak self] data, _, isComplete, error in
            guard let self, self.phase == .greeting || self.phase == .request else { return }
            if let data, !data.isEmpty {
                self.inbox.append(contentsOf: data)
            }
            if error != nil {
                self.close()
                return
            }
            if self.phase == .greeting, let first = self.inbox.first, (65...90).contains(first) {
                self.processHTTP(clientEnded: isComplete)
                return
            }
            if isComplete || self.inbox.count > 2048 {
                self.close()
                return
            }
            self.processHandshake()
        }
    }

    private func processHandshake() {
        if phase == .greeting {
            // VER | NMETHODS | METHODS
            guard inbox.count >= 2 else { readHandshake(); return }
            guard inbox[0] == 0x05 else { close(); return }
            let count = Int(inbox[1])
            guard inbox.count >= 2 + count else { readHandshake(); return }
            let methods = inbox[2..<(2 + count)]
            inbox.removeFirst(2 + count)
            guard methods.contains(0x00) else {
                phase = .failing
                client.send(content: Data([0x05, 0xff]), completion: .contentProcessed { [weak self] _ in
                    self?.close()
                })
                return
            }
            phase = .request
            client.send(content: Data([0x05, 0x00]), completion: .contentProcessed { [weak self] error in
                if error != nil { self?.close() }
            })
        }
        guard phase == .request else { return }
        // VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
        guard inbox.count >= 4 else { readHandshake(); return }
        guard inbox[0] == 0x05 else { close(); return }
        let command = inbox[1]
        switch SocksAddress.parse(inbox, at: 3) {
        case .needMore:
            readHandshake()
        case .invalid(let reply):
            fail(reply, "잘못된 요청")
        case .ok(let address, let length):
            inbox.removeFirst(3 + length)
            switch command {
            case 0x01:
                startConnect(address)
            case 0x03:
                startUDPAssociate(address)
            default:
                fail(.commandNotSupported, "지원하지 않는 명령 \(command)")
            }
        }
    }

    private func processHTTP(clientEnded: Bool) {
        guard HTTPProxyRequest.isLocalClient(client.endpoint) else {
            close()
            return
        }
        let data = Data(inbox)
        guard let end = data.range(of: HTTPProxyRequest.headerEnd)?.upperBound else {
            if data.count >= HTTPProxyRequest.maxHeaderSize {
                failHTTP("431 Request Header Fields Too Large")
            } else if clientEnded {
                close()
            } else {
                readHandshake()
            }
            return
        }
        guard end <= HTTPProxyRequest.maxHeaderSize else {
            failHTTP("431 Request Header Fields Too Large")
            return
        }
        do {
            let request = try HTTPProxyRequest.parse(data.prefix(end))
            isHTTP = true
            originRequest = request.originRequest
            inbox.removeFirst(end)
            if originRequest != nil {
                // Never forward pipelined request data to the first request's origin.
                inbox.removeAll()
            }
            startConnect(request.destination)
        } catch let error as HTTPProxyRequest.ParseError {
            failHTTP(error.status)
        } catch {
            close()
        }
    }

    private func failHTTP(_ status: String) {
        phase = .failing
        let response = Data("HTTP/1.1 \(status)\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".utf8)
        client.send(content: response, completion: .contentProcessed { [weak self] _ in self?.close() })
        armDeadline(3) { $0.close() }
    }

    private func sendReply(_ reply: SocksReply, bound: SocksAddress = .unspecified,
                           completion: @escaping (NWError?) -> Void) {
        let bytes: [UInt8] = [0x05, reply.rawValue, 0x00] + bound.encoded
        client.send(content: Data(bytes), completion: .contentProcessed(completion))
    }

    /// Sends a failure reply, then closes.
    private func fail(_ reply: SocksReply, _ reason: String) {
        guard phase != .closed, phase != .failing else { return }
        let wasConnecting = phase == .connecting
        phase = .failing
        graceTimer?.cancel()
        graceTimer = nil
        remote?.stateUpdateHandler = nil
        remote?.cancel()
        remote = nil
        if wasConnecting {
            server?.stats.update { $0.tcpFailed += 1 }
        }
        let name = target.map { "\($0)" } ?? "-"
        server?.log.add("실패 \(name): \(reason) (REP \(reply.rawValue))")
        if isHTTP {
            failHTTP("502 Bad Gateway")
            return
        }
        sendReply(reply) { [weak self] _ in self?.close() }
        // In case the client never drains the reply.
        armDeadline(3) { $0.close() }
    }

    private func armDeadline(_ seconds: TimeInterval, _ action: @escaping (TCPSession) -> Void) {
        deadline?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self, self.phase != .closed else { return }
            action(self)
        }
        deadline = item
        queue.asyncAfter(deadline: .now() + seconds, execute: item)
    }

    // MARK: - CONNECT

    private func startConnect(_ address: SocksAddress) {
        target = address
        guard let server else { close(); return }
        guard address.port != 0, let port = NWEndpoint.Port(rawValue: address.port) else {
            fail(.generalFailure, "포트 0")
            return
        }
        phase = .connecting
        countedActive = true
        server.stats.update {
            $0.tcpActive += 1
            $0.tcpTotal += 1
        }
        armDeadline(Self.connectTimeout) { session in
            let reply = session.lastWaitingError.map(SocksReply.from) ?? .hostUnreachable
            session.fail(reply, "연결 시간 초과")
        }
        if case .ipv4(let ipv4) = address.host, server.prefersNAT64 {
            // The outbound interface is IPv6-only: go through NAT64 straight away.
            triedNAT64 = true
            server.nat64Host(for: ipv4) { [weak self] host in
                guard let self, self.phase == .connecting else { return }
                self.openRemote(host ?? address.nwHost, port: port)
            }
        } else {
            openRemote(address.nwHost, port: port)
        }
    }

    private func openRemote(_ host: NWEndpoint.Host, port: NWEndpoint.Port) {
        guard let server else { close(); return }
        remote?.stateUpdateHandler = nil
        remote?.cancel()
        graceTimer?.cancel()
        graceTimer = nil
        lastWaitingError = nil
        let connection = NWConnection(host: host, port: port, using: server.outboundTCPParameters())
        remote = connection
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection, self.remote === connection else { return }
            switch state {
            case .ready:
                self.remoteReady()
            case .waiting(let error):
                self.remoteWaiting(error, port: port)
            case .failed(let error):
                if self.phase == .connecting {
                    self.fail(SocksReply.from(error), Socks5Server.describe(error))
                } else {
                    self.close()
                }
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    /// `.waiting` is where Network.framework parks refused / unroutable connections instead of
    /// failing them, so it has to be turned into a SOCKS failure here.
    private func remoteWaiting(_ error: NWError, port: NWEndpoint.Port) {
        guard phase == .connecting else { return }
        lastWaitingError = error
        if !triedNAT64, error.isNoRoute, case .ipv4(let ipv4)? = target?.host, let server {
            // No IPv4 route on the outbound interface: retry once through NAT64.
            triedNAT64 = true
            server.nat64Host(for: ipv4) { [weak self] host in
                guard let self, self.phase == .connecting else { return }
                if let host {
                    self.openRemote(host, port: port)
                } else {
                    self.fail(SocksReply.from(error), Socks5Server.describe(error))
                }
            }
            return
        }
        var immediate = false
        switch error {
        case .posix(let code):
            immediate = code == .ECONNREFUSED
        case .dns:
            immediate = true
        default:
            break
        }
        if immediate {
            fail(SocksReply.from(error), Socks5Server.describe(error))
            return
        }
        guard graceTimer == nil else { return }
        let item = DispatchWorkItem { [weak self] in
            guard let self, self.phase == .connecting else { return }
            let last = self.lastWaitingError ?? error
            self.fail(SocksReply.from(last), Socks5Server.describe(last))
        }
        graceTimer = item
        queue.asyncAfter(deadline: .now() + Self.waitingGrace, execute: item)
    }

    private func remoteReady() {
        guard phase == .connecting, let remote else { return }
        deadline?.cancel()
        deadline = nil
        graceTimer?.cancel()
        graceTimer = nil
        phase = .relaying
        touch()
        if let originRequest {
            upDone = true
            remote.send(content: originRequest, completion: .contentProcessed { [weak self] error in
                guard let self, self.phase == .relaying else { return }
                if error != nil { self.close(); return }
                self.server?.stats.update { $0.bytesUp += UInt64(originRequest.count) }
                self.pump(.down)
                self.armHalfCloseWatchdog()
            })
            return
        }

        let completed: (NWError?) -> Void = { [weak self] error in
            if error != nil { self?.close() }
        }
        if isHTTP {
            let response = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
            client.send(content: response, completion: .contentProcessed(completed))
        } else {
            // Retain the existing fixed-size SOCKS success response.
            sendReply(.succeeded, completion: completed)
        }
        if inbox.isEmpty {
            pump(.up)
        } else {
            // Bytes the client sent right behind the request.
            let early = Data(inbox)
            inbox.removeAll()
            remote.send(content: early, completion: .contentProcessed { [weak self] error in
                guard let self, self.phase == .relaying else { return }
                if error != nil { self.close(); return }
                self.server?.stats.update { $0.bytesUp += UInt64(early.count) }
                self.pump(.up)
            })
        }
        pump(.down)
    }

    // MARK: - Relay

    /// One read at a time per direction: the next `receive` is only issued once the previous
    /// chunk has been handed to the other side's stack, so a slow reader pushes back on the
    /// sender through TCP flow control instead of growing a buffer here.
    private func pump(_ direction: Direction) {
        guard phase == .relaying, let remote else { return }
        let source = direction == .up ? client : remote
        let sink = direction == .up ? remote : client
        source.receive(minimumIncompleteLength: 1, maximumLength: Self.chunkSize) { [weak self] data, _, isComplete, error in
            guard let self, self.phase == .relaying else { return }
            if let data, !data.isEmpty {
                self.touch()
                sink.send(content: data, completion: .contentProcessed { [weak self] sendError in
                    guard let self, self.phase == .relaying else { return }
                    if sendError != nil { self.close(); return }
                    let count = UInt64(data.count)
                    self.server?.stats.update {
                        if direction == .up { $0.bytesUp += count } else { $0.bytesDown += count }
                    }
                    if isComplete {
                        self.finish(direction, sink: sink)
                    } else if error != nil {
                        self.close()
                    } else {
                        self.pump(direction)
                    }
                })
            } else if isComplete && error == nil {
                self.finish(direction, sink: sink)
            } else {
                self.close()
            }
        }
    }

    /// The source sent FIN: pass it on (half-close) and keep the other direction running.
    private func finish(_ direction: Direction, sink: NWConnection) {
        if direction == .up { upDone = true } else { downDone = true }
        sink.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { [weak self] _ in
            guard let self, self.phase == .relaying else { return }
            if self.upDone && self.downDone { self.close() }
        })
        if !(upDone && downDone) {
            armHalfCloseWatchdog()
        }
    }

    private func touch() {
        lastActivity = DispatchTime.now().uptimeNanoseconds
    }

    private func armHalfCloseWatchdog() {
        guard !watchdogArmed else { return }
        watchdogArmed = true
        scheduleWatchdog()
    }

    private func scheduleWatchdog() {
        queue.asyncAfter(deadline: .now() + 30) { [weak self] in
            guard let self, self.phase == .relaying else { return }
            let idle = DispatchTime.now().uptimeNanoseconds &- self.lastActivity
            if idle > UInt64(Self.halfClosedIdle * 1_000_000_000) {
                self.close()
            } else {
                self.scheduleWatchdog()
            }
        }
    }

    // MARK: - UDP ASSOCIATE (control channel)

    private func startUDPAssociate(_ address: SocksAddress) {
        guard let server else { close(); return }
        deadline?.cancel()
        deadline = nil
        guard let peer = IPBytes.from(client.endpoint) else {
            fail(.generalFailure, "클라이언트 주소를 알 수 없음")
            return
        }
        phase = .udpControl
        inbox.removeAll()
        clientIP = peer.ip
        // DST.PORT is the port the client will send from, when it cares to say (usually 0).
        declaredUDPPort = address.port
        // BND.ADDR must be the address this very connection arrived on, e.g. 172.20.10.1 on
        // the hotspot bridge — that is the address the client can reach the UDP relay at.
        var bound = client.currentPath?.localEndpoint.flatMap { SocksAddress(endpoint: $0) } ?? .unspecified
        bound.port = server.udpPort
        server.registerUDPControl(self)
        sendReply(.succeeded, bound: bound) { [weak self] error in
            if error != nil { self?.close() }
        }
        monitorControl()
    }

    /// The association ends when the control connection does.
    private func monitorControl() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] _, _, isComplete, error in
            guard let self, self.phase == .udpControl else { return }
            if isComplete || error != nil {
                self.close()
            } else {
                self.monitorControl()
            }
        }
    }
}
