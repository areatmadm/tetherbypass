import Foundation
import Network

/// SOCKS5 server (no-auth, CONNECT + UDP ASSOCIATE).
///
/// Threading model: everything — both listeners, every NWConnection callback and all mutable
/// state of the server, its TCP sessions and its UDP associations — runs on the single serial
/// `queue`. The only things touched from other threads are `stats` and `log`, which lock.
final class Socks5Server {
    struct Config {
        var port: UInt16 = ProxySettings.defaultPort
        var forceCellular = true
        var advertiseBonjour = true
        /// An association (and each of its outbound flows) is dropped after this much silence.
        var udpIdleTimeout: TimeInterval = 120
    }

    enum State: Equatable {
        case stopped
        case starting
        case running
        case failed(String)
    }

    static let bonjourType = "_tetherbypass._tcp"
    static let bonjourName = "TetherBypass"
    static let maxAssociations = 2048
    /// Descriptors kept free for listeners, Bonjour, the path monitor and the system itself.
    static let fdReserve = 96
    /// An association younger than this (since its last datagram) is never reclaimed to make
    /// room for a new TCP connection.
    static let reclaimMinIdle: UInt64 = 5_000_000_000

    let queue = DispatchQueue(label: "local.tetherbypass.proxy", qos: .userInitiated)
    let stats = ProxyStats()
    let log: ProxyLog
    /// Called on `queue`. Set before `start()`.
    var onStateChange: ((State) -> Void)?

    // Everything below is confined to `queue`.
    private var config: Config
    private var state: State = .stopped
    private var tcpListener: NWListener?
    private var udpListener: NWListener?
    private var tcpReady = false
    private var udpReady = false
    private var sessions: [UInt64: TCPSession] = [:]
    private var udpControls: [UInt64: TCPSession] = [:]
    private var associations: [UInt64: UDPAssociation] = [:]
    private var nextID: UInt64 = 1
    /// Soft RLIMIT_NOFILE after `raiseFileDescriptorLimit()`. iOS starts at 256: without the
    /// raise, ~120 simultaneous connections end in EMFILE (reported as SOCKS reply 0x01).
    private var fdLimit = 256
    private var sweepTimer: DispatchSourceTimer?
    private var lastThrottledLog: [String: UInt64] = [:]
    // NAT64 (see Nat64.swift)
    private var pathMonitor: NWPathMonitor?
    private var outboundHasIPv4 = true
    private var nat64Prefix: Nat64Prefix?
    private var nat64NegativeUntil: UInt64 = 0
    private var nat64Probe: NWConnection?
    private var nat64Waiters: [(Nat64Prefix?) -> Void] = []

    init(config: Config, log: ProxyLog) {
        self.config = config
        self.log = log
    }

    // MARK: - Public API (callable from any thread)

    func start() {
        queue.async { self.startOnQueue() }
    }

    func stop() {
        queue.async {
            guard self.state != .stopped else { return }
            self.teardown()
            self.log.add("프록시 중지")
            self.setState(.stopped)
        }
    }

    func setForceCellular(_ on: Bool) {
        queue.async {
            guard self.config.forceCellular != on else { return }
            self.config.forceCellular = on
            self.log.add("셀룰러 강제 \(on ? "켬" : "끔") (새 연결부터 적용)")
            if self.state == .starting || self.state == .running {
                self.startPathMonitor()
            }
        }
    }

    // MARK: - Used by sessions (on `queue`)

    var udpIdleTimeout: TimeInterval {
        config.udpIdleTimeout
    }

    /// Port the UDP relay listens on (same number as the TCP port).
    var udpPort: UInt16 {
        udpListener?.port?.rawValue ?? config.port
    }

    /// True when outbound sockets are pinned to the cellular interface in this build.
    static var cellularPinningAvailable: Bool {
        #if os(iOS) && !targetEnvironment(simulator) && !targetEnvironment(macCatalyst)
        return true
        #else
        return false
        #endif
    }

    func outboundTCPParameters() -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = Int(TCPSession.connectTimeout)
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 120
        tcp.keepaliveInterval = 30
        tcp.keepaliveCount = 4
        let parameters = NWParameters(tls: nil, tcp: tcp)
        applyOutboundPolicy(parameters)
        return parameters
    }

    func outboundUDPParameters() -> NWParameters {
        let parameters = NWParameters.udp
        applyOutboundPolicy(parameters)
        return parameters
    }

    private func applyOutboundPolicy(_ parameters: NWParameters) {
        parameters.preferNoProxies = true
        #if os(iOS) && !targetEnvironment(simulator) && !targetEnvironment(macCatalyst)
        if config.forceCellular {
            parameters.requiredInterfaceType = .cellular
        }
        #endif
    }

    /// For events that can repeat per packet: at most one line per `key` every 5 seconds.
    func logThrottled(_ key: String, _ text: @autoclosure () -> String) {
        let now = DispatchTime.now().uptimeNanoseconds
        if let last = lastThrottledLog[key], now &- last < 5_000_000_000 { return }
        lastThrottledLog[key] = now
        log.add(text())
    }

    // MARK: - NAT64

    /// True when the outbound interface has IPv6 but no IPv4 (e.g. IPv6-only cellular while
    /// Wi‑Fi is the primary route): IPv4 literals must then go out as synthesized IPv6.
    var prefersNAT64: Bool {
        !outboundHasIPv4
    }

    /// Calls back on `queue` (possibly before returning) with the IPv6 host that reaches
    /// `ipv4` through the network's NAT64, or nil when there is no NAT64.
    func nat64Host(for ipv4: [UInt8], completion: @escaping (NWEndpoint.Host?) -> Void) {
        discoverNAT64 { prefix in
            let bytes = prefix.flatMap { $0.synthesize(ipv4) }
            completion(bytes.flatMap { IPv6Address(Data($0)) }.map { .ipv6($0) })
        }
    }

    private func discoverNAT64(_ completion: @escaping (Nat64Prefix?) -> Void) {
        if let nat64Prefix {
            completion(nat64Prefix)
            return
        }
        guard DispatchTime.now().uptimeNanoseconds >= nat64NegativeUntil else {
            completion(nil)
            return
        }
        nat64Waiters.append(completion)
        startNAT64Probe()
    }

    private func startNAT64Probe() {
        guard nat64Probe == nil else { return }
        // Resolving ipv4only.arpa on the outbound interface yields a synthesized AAAA when the
        // network does DNS64. A UDP NWConnection resolves without sending anything.
        let probe = NWConnection(host: .name("ipv4only.arpa", nil), port: 53, using: outboundUDPParameters())
        nat64Probe = probe
        probe.stateUpdateHandler = { [weak self, weak probe] state in
            guard let self, let probe, self.nat64Probe === probe else { return }
            switch state {
            case .ready:
                var found: Nat64Prefix?
                if case .hostPort(let host, _)? = probe.currentPath?.remoteEndpoint,
                   case .ipv6(let address) = host, address.asIPv4 == nil {
                    found = Nat64Prefix(wellKnownAnswer: [UInt8](address.rawValue))
                }
                self.finishNAT64Discovery(found)
            case .failed:
                self.finishNAT64Discovery(nil)
            default:
                break   // .waiting: the timeout below decides
            }
        }
        probe.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 5) { [weak self, weak probe] in
            guard let self, let probe, self.nat64Probe === probe else { return }
            self.finishNAT64Discovery(nil)
        }
    }

    private func finishNAT64Discovery(_ prefix: Nat64Prefix?) {
        nat64Probe?.stateUpdateHandler = nil
        nat64Probe?.cancel()
        nat64Probe = nil
        if let prefix {
            if nat64Prefix != prefix {
                log.add("NAT64 프리픽스 \(prefix.description) — IPv4 주소는 합성 IPv6로 연결")
            }
            nat64Prefix = prefix
        } else if nat64Prefix == nil {
            // Nothing known: don't probe again for every single connection.
            nat64NegativeUntil = DispatchTime.now().uptimeNanoseconds + 5_000_000_000
        }
        let prefix = prefix ?? nat64Prefix   // a failed refresh keeps the last known prefix
        let waiters = nat64Waiters
        nat64Waiters.removeAll()
        for waiter in waiters {
            waiter(prefix)
        }
    }

    /// Watches the interface outbound connections use, to know whether it carries IPv4.
    private func startPathMonitor() {
        pathMonitor?.cancel()
        let monitor: NWPathMonitor
        if Self.cellularPinningAvailable && config.forceCellular {
            monitor = NWPathMonitor(requiredInterfaceType: .cellular)
        } else {
            monitor = NWPathMonitor()
        }
        monitor.pathUpdateHandler = { [weak self, weak monitor] path in
            guard let self, let monitor, self.pathMonitor === monitor else { return }
            // "No IPv4" is only believed when IPv6 is there; with no path at all, connections
            // are attempted as-is and fail on their own.
            let hasIPv4 = path.supportsIPv4 || !path.supportsIPv6
            if hasIPv4 != self.outboundHasIPv4 {
                self.outboundHasIPv4 = hasIPv4
                self.log.add(hasIPv4 ? "외부 경로: IPv4 사용 가능" : "외부 경로: IPv6 전용 — NAT64 사용")
            }
            // Learn (or refresh) the prefix ahead of the first IPv4 connection. A prefix that is
            // already known stays in use meanwhile: path updates are frequent on cellular.
            self.nat64NegativeUntil = 0
            if !hasIPv4 {
                self.startNAT64Probe()
            } else if self.nat64Probe == nil {
                self.nat64Prefix = nil
            }
        }
        monitor.start(queue: queue)
        pathMonitor = monitor
    }

    // MARK: - Resource limits

    /// Descriptors the server may use (the rest is reserve).
    private var fdBudget: Int {
        max(64, fdLimit - Self.fdReserve)
    }

    /// Rough descriptor use: two sockets per TCP session (one for a UDP control connection) plus
    /// one per outbound UDP flow. Deliberately a slight over-estimate.
    private var fdEstimate: Int {
        sessions.count * 2 + stats.snapshot().udpOutboundFlows
    }

    /// Closes the least recently active associations (idle for at least `reclaimMinIdle`) until
    /// `needed` more descriptors fit. Returns whether they fit.
    private func makeRoom(_ needed: Int) -> Bool {
        let now = DispatchTime.now().uptimeNanoseconds
        while fdEstimate + needed > fdBudget {
            guard let oldest = associations.values.min(by: { $0.lastActivity < $1.lastActivity }),
                  now &- oldest.lastActivity >= Self.reclaimMinIdle else {
                return false
            }
            stats.update { $0.limitEvicted += 1 }
            logThrottled("limit-evict", "한도 도달: 유휴 UDP 연결 회수 (FD 추정 \(fdEstimate)/\(fdBudget), 세션 \(sessions.count))")
            oldest.close()
        }
        return true
    }

    /// Called by an association that had to drop an outbound flow to stay under its own cap.
    func noteFlowEvicted(_ association: UInt64, flows: Int) {
        stats.update { $0.limitEvicted += 1 }
        logThrottled("limit-flows", "한도 도달: UDP 연결 하나가 대상 \(flows)곳을 넘어 가장 오래된 흐름을 닫음")
    }

    // MARK: - Session bookkeeping

    func sessionDidClose(_ session: TCPSession) {
        sessions[session.id] = nil
        if udpControls.removeValue(forKey: session.id) != nil {
            // The association lives only as long as its TCP control connection.
            for flowID in session.boundFlows {
                associations[flowID]?.close()
            }
        }
    }

    func registerUDPControl(_ session: TCPSession) {
        udpControls[session.id] = session
    }

    func associationDidClose(_ association: UDPAssociation) {
        associations[association.id] = nil
        udpControls[association.controlID]?.boundFlows.remove(association.id)
    }

    // MARK: - Listeners

    private func startOnQueue() {
        guard state != .starting && state != .running else { return }
        guard let port = NWEndpoint.Port(rawValue: config.port), config.port != 0 else {
            setState(.failed("포트 번호가 올바르지 않습니다"))
            return
        }
        fdLimit = Self.raiseFileDescriptorLimit()
        log.add("파일 디스크립터 한도 \(fdLimit) (사용 예산 \(fdBudget))")
        tcpReady = false
        udpReady = false
        setState(.starting)
        do {
            let tcp = NWProtocolTCP.Options()
            tcp.noDelay = true
            tcp.enableKeepalive = true
            tcp.keepaliveIdle = 30
            tcp.keepaliveInterval = 10
            tcp.keepaliveCount = 3
            let tcpParameters = NWParameters(tls: nil, tcp: tcp)
            tcpParameters.allowLocalEndpointReuse = true
            let tcpListener = try NWListener(using: tcpParameters, on: port)
            if config.advertiseBonjour {
                // Fixed instance name: the default would broadcast the device's (owner's) name.
                tcpListener.service = NWListener.Service(name: Self.bonjourName, type: Self.bonjourType)
                tcpListener.serviceRegistrationUpdateHandler = { [weak self] change in
                    if case .add(let endpoint) = change {
                        self?.log.add("Bonjour 등록: \(endpoint)")
                    }
                }
            }
            tcpListener.stateUpdateHandler = { [weak self] state in
                self?.listenerStateChanged(state, isTCP: true)
            }
            tcpListener.newConnectionHandler = { [weak self] connection in
                self?.acceptTCP(connection)
            }

            let udpParameters = NWParameters.udp
            udpParameters.allowLocalEndpointReuse = true
            let udpListener = try NWListener(using: udpParameters, on: port)
            udpListener.stateUpdateHandler = { [weak self] state in
                self?.listenerStateChanged(state, isTCP: false)
            }
            udpListener.newConnectionHandler = { [weak self] connection in
                self?.acceptUDP(connection)
            }

            self.tcpListener = tcpListener
            self.udpListener = udpListener
            tcpListener.start(queue: queue)
            udpListener.start(queue: queue)
            startPathMonitor()

            let timer = DispatchSource.makeTimerSource(queue: queue)
            let interval = min(10, max(1, config.udpIdleTimeout / 4))
            timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .milliseconds(500))
            timer.setEventHandler { [weak self] in self?.sweep() }
            timer.resume()
            sweepTimer = timer
        } catch {
            teardown()
            let message = Self.describe(error)
            log.add("리스너 생성 실패: \(message)")
            setState(.failed(message))
        }
    }

    private func listenerStateChanged(_ listenerState: NWListener.State, isTCP: Bool) {
        guard state == .starting || state == .running else { return }
        let name = isTCP ? "TCP" : "UDP"
        switch listenerState {
        case .ready:
            if isTCP { tcpReady = true } else { udpReady = true }
            if tcpReady && udpReady && state == .starting {
                stats.update { $0.startedAt = Date() }
                let pinned = Self.cellularPinningAvailable && config.forceCellular
                log.add("SOCKS5 대기 중: TCP/UDP 포트 \(config.port)" + (pinned ? " · 셀룰러 강제" : ""))
                setState(.running)
            }
        case .waiting(let error):
            log.add("\(name) 리스너 대기: \(Self.describe(error))")
        case .failed(let error):
            let message = Self.describe(error)
            log.add("\(name) 리스너 실패: \(message)")
            teardown()
            setState(.failed(message))
        default:
            break
        }
    }

    private func acceptTCP(_ connection: NWConnection) {
        guard state == .running || state == .starting else {
            connection.cancel()
            return
        }
        // Each session costs up to two descriptors. Past the budget the kernel would start
        // failing socket() with EMFILE for everything, DNS and WireGuard relays included.
        guard makeRoom(2) else {
            stats.update { $0.limitRejected += 1 }
            logThrottled("limit-tcp", "한도 도달: 새 TCP 연결 거부 (FD 추정 \(fdEstimate)/\(fdBudget), 세션 \(sessions.count), UDP 연결 \(associations.count)). 클라이언트에는 인사 단계에서 연결 종료로 보입니다.")
            connection.start(queue: queue)
            connection.cancel()
            return
        }
        let id = nextID
        nextID += 1
        let session = TCPSession(id: id, client: connection, server: self)
        sessions[id] = session
        session.start()
    }

    private func acceptUDP(_ connection: NWConnection) {
        guard state == .running,
              let peer = IPBytes.from(connection.endpoint),
              let control = pickControl(ip: peer.ip, port: peer.port) else {
            // No UDP ASSOCIATE control connection from this host: not our client.
            stats.update { $0.udpDropped += 1 }
            logThrottled("udp-reject", "UDP 거부: 연결된 ASSOCIATE 없음 (\(connection.endpoint))")
            connection.start(queue: queue)
            connection.cancel()
            return
        }
        if associations.count >= Self.maxAssociations || fdEstimate + 1 > fdBudget,
           let oldest = associations.values.min(by: { $0.lastActivity < $1.lastActivity }) {
            stats.update { $0.limitEvicted += 1 }
            logThrottled("limit-udp", "한도 도달: 가장 오래된 UDP 연결 회수 (연결 \(associations.count)/\(Self.maxAssociations), FD 추정 \(fdEstimate)/\(fdBudget))")
            oldest.close()
        }
        let id = nextID
        nextID += 1
        let association = UDPAssociation(id: id, flow: connection, controlID: control.id, server: self)
        associations[id] = association
        control.boundFlows.insert(id)
        association.start()
    }

    /// Finds the TCP control connection a new inbound UDP flow belongs to.
    ///
    /// 1. A control whose ASSOCIATE request declared exactly this source port.
    /// 2. Otherwise the oldest control from the same IP that has no flow yet (clients send their
    ///    first datagram right after the reply, so arrival order follows request order).
    /// 3. Otherwise the newest control from that IP (one control used with several sockets).
    private func pickControl(ip: [UInt8], port: UInt16) -> TCPSession? {
        var exact: TCPSession?
        var oldestUnbound: TCPSession?
        var newest: TCPSession?
        for control in udpControls.values where control.clientIP == ip {
            if control.declaredUDPPort != 0 {
                if control.declaredUDPPort == port, exact.map({ control.id < $0.id }) ?? true {
                    exact = control
                }
                continue
            }
            if control.boundFlows.isEmpty, oldestUnbound.map({ control.id < $0.id }) ?? true {
                oldestUnbound = control
            }
            if newest.map({ control.id > $0.id }) ?? true {
                newest = control
            }
        }
        return exact ?? oldestUnbound ?? newest
    }

    private func sweep() {
        let now = DispatchTime.now().uptimeNanoseconds
        for association in Array(associations.values) where association.sweep(now: now) {
            association.close()
        }
    }

    private func teardown() {
        sweepTimer?.cancel()
        sweepTimer = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        for listener in [tcpListener, udpListener] {
            listener?.stateUpdateHandler = nil
            listener?.newConnectionHandler = nil
            listener?.cancel()
        }
        tcpListener = nil
        udpListener = nil
        tcpReady = false
        udpReady = false
        for session in Array(sessions.values) {
            session.close()
        }
        for association in Array(associations.values) {
            association.close()
        }
        sessions.removeAll()
        udpControls.removeAll()
        associations.removeAll()
        finishNAT64Discovery(nil)
        outboundHasIPv4 = true
        nat64Prefix = nil
        nat64NegativeUntil = 0
    }

    private func setState(_ newState: State) {
        guard state != newState else { return }
        state = newState
        onStateChange?(newState)
    }

    // MARK: - Helpers

    static func describe(_ error: Error) -> String {
        if let nwError = error as? NWError {
            switch nwError {
            case .posix(let code):
                if code == .EADDRINUSE { return "포트가 이미 사용 중입니다" }
                if code == .EACCES || code == .EPERM { return "이 포트를 열 권한이 없습니다" }
                return String(cString: strerror(code.rawValue))
            case .dns(let code):
                return "호스트 이름을 찾을 수 없음 (DNS \(code))"
            default:
                return "\(nwError)"
            }
        }
        return error.localizedDescription
    }

    /// A busy tethered PC easily holds a few hundred connections (two sockets each).
    /// Returns the soft limit in effect afterwards (read back, because setrlimit may be refused).
    private static func raiseFileDescriptorLimit() -> Int {
        var limit = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &limit) == 0 else { return 256 }
        let wanted = min(rlim_t(OPEN_MAX), limit.rlim_max)
        if limit.rlim_cur < wanted {
            var raised = limit
            raised.rlim_cur = wanted
            _ = setrlimit(RLIMIT_NOFILE, &raised)
            if getrlimit(RLIMIT_NOFILE, &limit) != 0 { return 256 }
        }
        return Int(min(limit.rlim_cur, rlim_t(OPEN_MAX)))
    }
}
