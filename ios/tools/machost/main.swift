// Command-line host for the SOCKS5 core (TetherBypass/Core/*.swift) on macOS.
// Lets the proxy logic be exercised without a simulator or device:
//   tools/build_machost.sh && build/machost -tb.port 11080
// Accepts the same -tb.* overrides as the app. Bonjour is off unless -tb.bonjour YES.
// Extra switches: -tb.udpIdle <seconds>, -tb.restart YES. Prints STATE / LOG / STATS lines.
import Foundation

setvbuf(stdout, nil, _IOLBF, 0)

let settings = ProxySettings.load()
let defaults = UserDefaults.standard
let log = ProxyLog(capacity: 500)
log.echo = { print("LOG \($0)") }

func makeServer() -> Socks5Server {
    var config = Socks5Server.Config(port: settings.port,
                                     forceCellular: settings.forceCellular,
                                     advertiseBonjour: defaults.bool(forKey: SettingsKey.bonjour))
    // -tb.udpIdle <seconds>: shorten the UDP idle timeout so expiry can be tested quickly.
    let idle = defaults.double(forKey: "tb.udpIdle")
    if idle > 0 { config.udpIdleTimeout = idle }
    let server = Socks5Server(config: config, log: log)
    server.onStateChange = { state in
        print("STATE \(state)")
        if case .failed = state { exit(2) }
    }
    return server
}

var server = makeServer()
server.start()

// -tb.restart YES: stop after 1 s and start a fresh server on the same port (rebind check).
if defaults.bool(forKey: "tb.restart") {
    DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
        server.stop()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
            print("RESTART")
            server = makeServer()
            server.start()
        }
    }
}

var lastStats = ProxyStatsSnapshot()
let statsTimer = DispatchSource.makeTimerSource(queue: .main)
statsTimer.schedule(deadline: .now() + 1, repeating: 1)
statsTimer.setEventHandler {
    var s = server.stats.snapshot()
    s.startedAt = nil
    guard s != lastStats else { return }
    lastStats = s
    print("STATS tcpActive=\(s.tcpActive) tcpTotal=\(s.tcpTotal) tcpFailed=\(s.tcpFailed) " +
          "udpAssoc=\(s.udpAssociations) udpAssocTotal=\(s.udpAssociationsTotal) udpFlows=\(s.udpOutboundFlows) " +
          "udpUp=\(s.udpDatagramsUp) udpDown=\(s.udpDatagramsDown) udpDropped=\(s.udpDropped) " +
          "bytesUp=\(s.bytesUp) bytesDown=\(s.bytesDown)")
}
statsTimer.resume()

signal(SIGINT) { _ in exit(0) }
signal(SIGTERM) { _ in exit(0) }
dispatchMain()
