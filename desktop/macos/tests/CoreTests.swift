import Foundation

var failures = 0
func check(_ ok: Bool, _ what: String, line: Int = #line) {
    if !ok { failures += 1; print("FAIL (line \(line)): \(what)") }
}

@main
struct CoreTests {
    static func main() {
        // port validation
        check(PortInput.parse("1080") == 1080, "1080")
        check(PortInput.parse(" 8080 ") == 8080, "trim")
        check(PortInput.parse("1") == 1 && PortInput.parse("65535") == 65535, "bounds")
        for bad in ["", "0", "65536", "-1", "+80", "1e3", "10 80", "abc", "１０８０", "123456", "0x50", "1.5"] {
            check(PortInput.parse(bad) == nil, "reject \(bad)")
        }

        // arguments
        let args = Command.upArguments(wifi: "en0", port: 1081, wireGuard: false)
        check(args == ["up", "--wait", "en0", "--port", "1081", "-v", "--detach"], "args \(args)")
        check(Command.upArguments(wifi: "en0", port: 1080, wireGuard: true).contains("--primary-service"), "wireguard")
        let script = Command.startScript(command: "/usr/bin/env -u TB_STATE_FILE '/x/tb'", arguments: args,
                                         logPath: "/var/run/l.log", uid: 501)
        check(script.contains("'--port' '1081'"), "port in script")
        check(script.contains("</dev/null >'/var/run/l.log' 2>&1 &"), "background redirect")
        check(Command.shellWord("a'b") == "'a'\\''b'", "quote")

        // status parsing
        check(TunnelState.parse(status: 0, output: "waiting\n") == .waiting, "waiting")
        check(TunnelState.parse(status: 0, output: "active\nreason=x\n") == .active, "first line only")
        check(TunnelState.parse(status: 1, output: "off") == .unavailable, "error status")
        check(TunnelState.parse(status: 0, output: "weird") == .unavailable, "unknown")
        check(TunnelState.parseReason(status: 0, output: "waiting\nproxy\t172.20.10.1\t1080\trefused\n") == ["proxy", "172.20.10.1", "1080", "refused"], "reason line")
        check(TunnelState.parseReason(status: 0, output: "waiting\n").isEmpty, "no reason")
        check(TunnelState.parseReason(status: 0, output: "active\nproxy\tx\n").isEmpty, "reason only while waiting")
        check(TunnelState.parseReason(status: 1, output: "waiting\nchanged\n").isEmpty, "reason ignored on error")

        // stop verdicts
        check(StopReport.verdict(after: .off) == .clean, "off clean")
        check(StopReport.verdict(after: .stale) == .needsRecovery, "stale")
        check(StopReport.verdict(after: .active) == .notStopped, "active")
        check(StopReport.verdict(after: .waiting) == .notStopped, "waiting")
        check(StopReport.summary("• x\n결과: 강제 종료 후 네트워크를 복구했습니다.\n확인: 없음\n").hasPrefix("결과: 강제"), "summary")
        check(StopReport.message(for: .notStopped, summary: "")!.contains("sudo tb down"), "notStopped hint")

        // controls: stop must never be a dead end
        for state in [TunnelState.waiting, .active, .stale] {
            let idle = Controls.plan(state: state, phase: .idle, portValid: true)
            check(idle.showStop && idle.stopEnabled && !idle.showStart, "stop usable in \(state)")
            check(!idle.portEditable, "port locked in \(state)")
        }
        let stopping = Controls.plan(state: .active, phase: .stopping, portValid: true)
        check(stopping.showStop && !stopping.stopEnabled && stopping.stopTitle == "중지하는 중…", "stopping")
        let off = Controls.plan(state: .off, phase: .idle, portValid: true)
        check(off.showStart && off.startEnabled && off.portEditable, "off")
        check(!Controls.plan(state: .off, phase: .idle, portValid: false).startEnabled, "invalid port blocks start")
        check(!Controls.plan(state: .off, phase: .starting, portValid: true).portEditable, "port locked while starting")
        // after the stop finished and state is off again, everything is usable
        check(Controls.plan(state: .off, phase: .idle, portValid: true).showStart, "restart possible")
        check(Controls.plan(state: .unavailable, phase: .idle, portValid: true).showStop == false, "unavailable")

        // quit advice
        check(QuitAdvice.warning(state: .active, phase: .idle) != nil, "quit active warns")
        check(QuitAdvice.warning(state: .waiting, phase: .idle) != nil, "quit waiting warns")
        check(QuitAdvice.warning(state: .stale, phase: .idle) != nil, "quit stale warns")
        check(QuitAdvice.warning(state: .active, phase: .stopping) != nil, "quit while stopping warns")
        check(QuitAdvice.warning(state: .off, phase: .idle) == nil, "quit off silent")

        if failures == 0 { print("all Swift core tests passed") } else { exit(1) }
    }
}
