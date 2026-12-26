import Foundation
import SwiftUI

/// Owns the server, the background keep-alive and the persisted settings; publishes UI state.
@MainActor
final class ProxyController: ObservableObject {
    enum Status: Equatable {
        case stopped
        case starting
        case running(port: UInt16)
        case failed(String)
    }

    @Published private(set) var status: Status = .stopped
    @Published private(set) var stats = ProxyStatsSnapshot()
    @Published private(set) var logEntries: [ProxyLog.Entry] = []
    @Published private(set) var interfaces: [InterfaceAddress] = []

    @Published var portText: String {
        didSet {
            if let port = Self.parsePort(portText) {
                defaults.set(Int(port), forKey: SettingsKey.port)
            }
        }
    }
    @Published var forceCellular: Bool {
        didSet {
            defaults.set(forceCellular, forKey: SettingsKey.forceCellular)
            server?.setForceCellular(forceCellular)
        }
    }
    @Published var autostart: Bool {
        didSet { defaults.set(autostart, forKey: SettingsKey.autostart) }
    }

    private let defaults = UserDefaults.standard
    private let log = ProxyLog(capacity: 300)
    private let keepAlive: BackgroundKeepAlive
    private let advertiseBonjour: Bool
    private let keepAliveEnabled: Bool
    private var server: Socks5Server?
    private var hasBeenRunning = false
    private var restartAttempts = 0
    private var restartWork: DispatchWorkItem?
    private var lastLogID: UInt64 = 0

    init() {
        let settings = ProxySettings.load()
        portText = String(settings.port)
        forceCellular = settings.forceCellular
        autostart = settings.autostart
        advertiseBonjour = settings.advertiseBonjour
        keepAliveEnabled = settings.keepAlive
        keepAlive = BackgroundKeepAlive(log: log)
        // Mirror the log to stdout so `devicectl device process launch --console` (or Xcode's
        // console) shows it when the screen cannot be seen.
        setvbuf(stdout, nil, _IOLBF, 0)
        signal(SIGPIPE, SIG_IGN)   // a console that went away must not kill the proxy
        log.echo = { print("[TetherBypass] \($0)") }
        if defaults.bool(forKey: SettingsKey.statsLog) {
            startStatsLog()
        }
        interfaces = InterfaceAddress.current()
        if settings.autostart {
            start()
        }
    }

    var isOn: Bool {
        server != nil || restartWork != nil
    }

    var canEditPort: Bool {
        !isOn
    }

    /// The hotspot bridge address the PC should connect to, when the hotspot is up.
    var hotspotAddress: String? {
        interfaces.first { $0.kind == .hotspot }?.address
    }

    var activePort: UInt16 {
        if case .running(let port) = status { return port }
        return Self.parsePort(portText) ?? ProxySettings.defaultPort
    }

    // MARK: - Start / stop

    func start() {
        restartAttempts = 0
        launchServer()
    }

    func stop() {
        restartWork?.cancel()
        restartWork = nil
        server?.stop()
        server = nil
        hasBeenRunning = false
        keepAlive.stop()
        status = .stopped
        refresh()
    }

    private func launchServer() {
        guard server == nil else { return }
        guard let port = Self.parsePort(portText) else {
            status = .failed("포트 번호가 올바르지 않습니다 (1–65535)")
            return
        }
        let config = Socks5Server.Config(port: port,
                                         forceCellular: forceCellular,
                                         advertiseBonjour: advertiseBonjour)
        let newServer = Socks5Server(config: config, log: log)
        newServer.onStateChange = { [weak self, weak newServer] state in
            Task { @MainActor in
                guard let self, let newServer, self.server === newServer else { return }
                self.serverStateChanged(state, port: port)
            }
        }
        server = newServer
        hasBeenRunning = false
        status = .starting
        newServer.start()
        // Silent audio keeps the process alive while backgrounded / locked.
        if keepAliveEnabled {
            keepAlive.start()
        } else {
            log.add("백그라운드 유지 꺼짐 (-tb.keepalive NO)")
        }
    }

    private func serverStateChanged(_ state: Socks5Server.State, port: UInt16) {
        switch state {
        case .starting:
            status = .starting
        case .running:
            hasBeenRunning = true
            restartAttempts = 0
            status = .running(port: port)
        case .failed(let message):
            server = nil
            status = .failed(message)
            // A listener that dies after it was up (e.g. sockets reclaimed while suspended)
            // is restarted; a bind error on the first attempt is left for the user.
            if hasBeenRunning && restartAttempts < 5 {
                restartAttempts += 1
                log.add("리스너 재시작 시도 \(restartAttempts)/5")
                let work = DispatchWorkItem { [weak self] in
                    guard let self else { return }
                    self.restartWork = nil
                    self.launchServer()
                    self.hasBeenRunning = true
                }
                restartWork = work
                DispatchQueue.main.asyncAfter(deadline: .now() + 2, execute: work)
            } else {
                hasBeenRunning = false
                keepAlive.stop()
            }
        case .stopped:
            break
        }
        refresh()
    }

    // MARK: - UI refresh (polled once a second while the app is visible)

    func refresh() {
        if let server {
            let snapshot = server.stats.snapshot()
            if snapshot != stats { stats = snapshot }
        }
        let newest = log.lastID
        if newest != lastLogID {
            lastLogID = newest
            logEntries = log.snapshot()
        }
        let current = InterfaceAddress.current()
        if current != interfaces { interfaces = current }
    }

    /// Debug aid (`-tb.statslog YES`): counters on stdout, for runs where the screen is not visible.
    private func startStatsLog() {
        var last = ProxyStatsSnapshot()
        let timer = Timer(timeInterval: 2, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, let s = self.server?.stats.snapshot(), s != last else { return }
                last = s
                print("[TetherBypass] STATS tcpActive=\(s.tcpActive) tcpTotal=\(s.tcpTotal) tcpFailed=\(s.tcpFailed) " +
                      "udpAssoc=\(s.udpAssociations) udpFlows=\(s.udpOutboundFlows) udpUp=\(s.udpDatagramsUp) " +
                      "udpDown=\(s.udpDatagramsDown) udpDropped=\(s.udpDropped) limitRejected=\(s.limitRejected) limitEvicted=\(s.limitEvicted) bytesUp=\(s.bytesUp) bytesDown=\(s.bytesDown)")
            }
        }
        RunLoop.main.add(timer, forMode: .common)
    }

    private static func parsePort(_ text: String) -> UInt16? {
        guard let value = Int(text.trimmingCharacters(in: .whitespaces)), (1...65535).contains(value) else {
            return nil
        }
        return UInt16(value)
    }
}
