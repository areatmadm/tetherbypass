import AppKit
import CoreWLAN
import SwiftUI

private enum TunnelState: String {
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
}

private struct CommandResult {
    let status: Int32
    let output: String
}

private enum Engine {
    static let logPath = "/var/run/tetherbypass-menu.log"

    static func run(_ executable: String, _ arguments: [String]) -> CommandResult {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = pipe
        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return CommandResult(status: process.terminationStatus,
                                 output: String(decoding: data, as: UTF8.self))
        } catch {
            return CommandResult(status: 1, output: error.localizedDescription)
        }
    }

    static func privileged(_ command: String) -> CommandResult {
        run("/usr/bin/osascript", [
            "-e", "on run argv",
            "-e", "do shell script (item 1 of argv) with administrator privileges",
            "-e", "end run",
            command
        ])
    }

    static func shellWord(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func tail() -> String {
        guard let file = try? FileHandle(forReadingFrom: URL(fileURLWithPath: logPath)) else {
            return "앱에서 시작한 터널의 로그가 여기에 표시됩니다."
        }
        defer { try? file.close() }
        guard let size = try? file.seekToEnd() else { return "" }
        try? file.seek(toOffset: size > 48_000 ? size - 48_000 : 0)
        return String(decoding: (try? file.read(upToCount: 48_000)) ?? Data(), as: UTF8.self)
    }
}

@MainActor
private final class TunnelModel: ObservableObject {
    @Published var state: TunnelState = .unavailable
    @Published var busy = false
    @Published var message: String?
    @Published var waitReason: [String] = []
    @Published var log = ""
    let executable = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/tb").path
    private var polling = false

    private var command: String {
        "/usr/bin/env -u TB_STATE_FILE " + Engine.shellWord(executable)
    }

    func refresh() {
        guard !polling else { return }
        polling = true
        let executable = executable
        Task {
            let snapshot = await Task.detached {
                let result = Engine.run("/usr/bin/env", ["-u", "TB_STATE_FILE", executable, "status", "--brief", "--reason"])
                return (result, Engine.tail())
            }.value
            // First line: state. Optional second line: tab separated wait reason.
            let lines = snapshot.0.output.split(separator: "\n", omittingEmptySubsequences: true)
            state = snapshot.0.status == 0
                ? TunnelState(rawValue: lines.first.map { $0.trimmingCharacters(in: .whitespaces) } ?? "") ?? .unavailable
                : .unavailable
            waitReason = state == .waiting && lines.count > 1
                ? lines[1].split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
                : []
            log = snapshot.1
            polling = false
        }
    }

    func start(wireGuard: Bool) {
        guard state == .off && !busy else { return }
        guard let wifi = CWWiFiClient.shared().interface()?.interfaceName else {
            message = "Mac의 Wi-Fi 인터페이스를 찾을 수 없습니다."
            return
        }
        let options = wireGuard ? " --takeover-default --capture-scoped --primary-service" : ""
        // The log resides under a root-controlled directory. Replace it using a new file.
        let script = """
        set -e
        log=$(/usr/bin/mktemp /var/run/tetherbypass-menu.XXXXXX)
        /usr/sbin/chown \(getuid()) "$log"
        /bin/mv -f "$log" \(Engine.shellWord(Engine.logPath))
        \(command) up --wait \(Engine.shellWord(wifi)) -v\(options) </dev/null >\(Engine.shellWord(Engine.logPath)) 2>&1 &
        """
        perform(script, starting: true)
    }

    func stopOrRecover() {
        guard !busy else { return }
        switch state {
        case .waiting, .active: perform(command + " stop")
        case .stale: perform(command + " down")
        default: return
        }
    }

    private func perform(_ script: String, starting: Bool = false) {
        busy = true
        message = nil
        Task {
            let result = await Task.detached { Engine.privileged(script) }.value
            if result.status != 0 {
                message = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
            } else if starting {
                for _ in 0..<12 {
                    refresh()
                    try? await Task.sleep(for: .milliseconds(250))
                    if state == .waiting || state == .active { break }
                }
                if state == .off {
                    message = "터널을 시작하지 못했습니다. 로그를 확인하세요."
                }
            }
            refresh()
            busy = false
        }
    }
}

/// Explains why the wait phase has not finished, from the reason code the
/// `tb` process wrote (see `waitstate.rs`). Unknown or missing codes fall back
/// to the generic hotspot hint.
private func waitingMessage(_ reason: [String]) -> String {
    func arg(_ i: Int) -> String { i < reason.count ? reason[i] : "?" }
    switch reason.first ?? "" {
    case "other-default":
        return "기본 네트워크가 다른 연결(\(arg(1)))입니다. Wi-Fi가 핫스팟에 연결돼 있어도 USB·이더넷 등 다른 연결이 우선이면 대기가 끝나지 않습니다. 그 연결을 끄세요."
    case "phone-offlink":
        return "폰 주소(\(arg(1)))가 현재 Wi-Fi 네트워크 안에 없습니다. 핫스팟에 연결했는지 확인하세요."
    case "probing":
        return "핫스팟에 연결됨. 폰 앱의 프록시(\(arg(1)))를 확인하는 중입니다…"
    case "proxy":
        return "Wi-Fi는 연결됐지만 폰 앱의 프록시(\(arg(1)):\(arg(2)))에 접속할 수 없습니다. 폰 앱이 실행 중인지, 포트가 폰 앱과 같은지, 연결한 Wi-Fi가 폰 핫스팟이 맞는지 확인하세요. (\(arg(3)))"
    case "changed":
        return "점검하는 동안 네트워크가 바뀌었습니다. 다시 확인하는 중입니다…"
    case "configuring":
        return "핫스팟 확인됨. 터널을 설정하는 중입니다…"
    default:
        return "Mac을 휴대폰 핫스팟에 연결하세요."
    }
}

@main
@MainActor
private struct TetherBypassApp: App {
    @StateObject private var model: TunnelModel
    @AppStorage("wireGuard") private var wireGuard = false
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        MenuBarExtra("TetherBypass", systemImage: model.state.icon) {
            VStack(alignment: .leading, spacing: 12) {
                Label(model.state.title, systemImage: model.state.icon)
                    .font(.headline)
                if model.busy {
                    ProgressView().controlSize(.small)
                }
                if model.state == .waiting {
                    Text(waitingMessage(model.waitReason))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                if model.state == .off {
                    Toggle("WireGuard 호환 모드", isOn: $wireGuard)
                        .disabled(model.busy)
                    Button("시작") { model.start(wireGuard: wireGuard) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.busy)
                } else if model.state != .unavailable {
                    Button(model.state == .stale ? "네트워크 복구" : "중지") {
                        model.stopOrRecover()
                    }
                    .disabled(model.busy)
                }
                if let message = model.message {
                    Text(message).font(.callout).foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                Divider()
                HStack {
                    Button("로그 보기") {
                        openWindow(id: "log")
                        NSApp.activate(ignoringOtherApps: true)
                    }
                    Spacer()
                    Button("메뉴바 앱 종료") { NSApp.terminate(nil) }
                        .disabled(model.busy || model.state == .active || model.state == .waiting)
                }
            }
            .padding(16)
            .frame(width: 300)
            .task { model.refresh() }
        }
        .menuBarExtraStyle(.window)

        Window("TetherBypass 로그", id: "log") {
            ScrollView {
                Text(model.log)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .frame(minWidth: 440, minHeight: 260)
            .task { model.refresh() }
        }

        Settings {
            EmptyView()
        }
    }

    init() {
        let model = TunnelModel()
        _model = StateObject(wrappedValue: model)
        Task { @MainActor in
            while !Task.isCancelled {
                model.refresh()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }
}
