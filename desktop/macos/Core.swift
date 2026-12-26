// Pure logic of the menu bar app (no UI, no processes), kept separate so that
// it can be compiled and tested by `macos/test.sh` without launching the app.

enum TunnelState: String {
    case off, waiting, active, stale, unavailable

    var title: String {
        switch self {
        case .off: "꺼짐"
        case .waiting: "핫스팟 연결 대기 중"
        case .active: "터널 연결됨"
        case .stale: "네트워크 복구 필요"
        case .unavailable: "터널 상태를 읽을 수 없음"
        }
    }

    var icon: String {
        switch self {
        case .off: "network"
        case .waiting: "clock"
        case .active: "checkmark.shield.fill"
        case .stale, .unavailable: "exclamationmark.triangle"
        }
    }

    /// Output of `tb status --brief` (first line) and its exit status.
    static func parse(status: Int32, output: String) -> TunnelState {
        guard status == 0 else { return .unavailable }
        let first = output.split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        return TunnelState(rawValue: first.trimmingCharacters(in: .whitespaces)) ?? .unavailable
    }

    /// Second line of `tb status --brief --reason`: the tab separated wait
    /// reason (code, arguments). Only meaningful while the state is `waiting`.
    static func parseReason(status: Int32, output: String) -> [String] {
        guard parse(status: status, output: output) == .waiting else { return [] }
        let lines = output.split(whereSeparator: \.isNewline)
        guard lines.count > 1 else { return [] }
        return lines[1].split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
    }
}

/// What the app is doing right now, independent of what `tb` reports.
enum Phase: Equatable {
    case idle, starting, stopping
}

enum PortInput {
    static let defaultPort = 1080
    static let message = "포트는 1~65535 사이의 숫자여야 합니다."

    /// Digits only (no sign, spaces inside, or leading garbage), 1...65535.
    static func parse(_ text: String) -> Int? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, trimmed.count <= 5,
              trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
              let value = Int(trimmed), (1...65535).contains(value) else { return nil }
        return value
    }
}

enum Command {
    static func shellWord(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Arguments of `tb up` for the menu bar. `--detach` puts the tunnel in its
    /// own session so that the privileged shell ending cannot signal it.
    static func upArguments(wifi: String, port: Int, wireGuard: Bool) -> [String] {
        var args = ["up", "--wait", wifi, "--port", String(port), "-v", "--detach"]
        if wireGuard { args += ["--takeover-default", "--capture-scoped", "--primary-service"] }
        return args
    }

    /// Root script that replaces the log file and starts `tb up` in the background.
    static func startScript(command: String, arguments: [String], logPath: String, uid: UInt32) -> String {
        let args = arguments.map(shellWord).joined(separator: " ")
        return """
        set -e
        log=$(/usr/bin/mktemp /var/run/tetherbypass-menu.XXXXXX)
        /usr/sbin/chown \(uid) "$log"
        /bin/mv -f "$log" \(shellWord(logPath))
        \(command) \(args) </dev/null >\(shellWord(logPath)) 2>&1 &
        """
    }
}

/// What to show after `tb stop` / `tb down` finished and the state was re-read.
enum StopVerdict: Equatable {
    case clean
    case needsRecovery
    case notStopped
}

enum StopReport {
    /// The decisive line of `tb stop` output ("결과: ..."), or all of it.
    static func summary(_ output: String) -> String {
        let lines = output.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        if let result = lines.last(where: { $0.hasPrefix("결과:") }) {
            let verify = lines.last(where: { $0.hasPrefix("확인:") })
            return [result, verify].compactMap { $0 }.joined(separator: " ")
        }
        return lines.suffix(4).joined(separator: "\n")
    }

    /// State seen after a stop/recover request; `final` is true once polling is over.
    static func verdict(after state: TunnelState) -> StopVerdict {
        switch state {
        case .off: .clean
        case .stale: .needsRecovery
        case .waiting, .active, .unavailable: .notStopped
        }
    }

    static func message(for verdict: StopVerdict, summary: String) -> String? {
        switch verdict {
        case .clean: summary.isEmpty ? nil : summary
        case .needsRecovery:
            "중지했지만 복구하지 못한 설정이 남았습니다. '네트워크 복구'를 눌러 주세요."
        case .notStopped:
            "터널이 아직 꺼지지 않았습니다. 다시 '중지'를 누르거나, 터미널에서 sudo tb down 을 실행하세요."
        }
    }
}

struct Controls: Equatable {
    var showStart: Bool
    var showStop: Bool
    var stopTitle: String
    var stopEnabled: Bool
    var startEnabled: Bool
    var portEditable: Bool

    static func plan(state: TunnelState, phase: Phase, portValid: Bool) -> Controls {
        let idle = phase == .idle
        let off = state == .off
        let stoppable = state == .waiting || state == .active || state == .stale
        return Controls(
            showStart: off && phase != .stopping,
            showStop: stoppable || phase == .stopping,
            stopTitle: phase == .stopping ? "중지하는 중…" : (state == .stale ? "네트워크 복구" : "중지"),
            stopEnabled: idle,
            startEnabled: idle && portValid,
            portEditable: idle && off)
    }
}

enum QuitAdvice {
    /// Warning to show before quitting, or nil when quitting leaves nothing behind.
    static func warning(state: TunnelState, phase: Phase) -> String? {
        if phase == .stopping { return "터널을 중지하는 중입니다. 지금 종료하면 중지가 끝났는지 확인할 수 없습니다." }
        switch state {
        case .waiting, .active:
            return "터널이 켜져 있습니다. 앱을 종료해도 터널과 방화벽 차단은 계속 유지됩니다. 먼저 '중지'를 누르는 것을 권장합니다."
        case .stale:
            return "네트워크 복구가 필요한 상태입니다. 복구하지 않고 종료하면 인터넷이 차단된 채로 남을 수 있습니다."
        case .off, .unavailable:
            return nil
        }
    }
}
